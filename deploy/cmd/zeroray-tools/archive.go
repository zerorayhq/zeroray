package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(s string) error { *l = append(*l, s); return nil }

// runArchive writes DIR as a tar archive (gzip with -z) to stdout, with the
// member names of "tar -C DIR -c ." ("./", "./name", ...), so archives of
// older releases and of this command look the same to restore.sh and to
// "tar -t". Regular files, directories and symbolic links are archived with
// their modes, owners and times; other file types are skipped with a note.
// -exclude leaves out a path relative to DIR (with or without "./") and
// everything below it.
func runArchive(_ context.Context, args []string, _ io.Reader, stdout, stderr io.Writer) error {
	fl := newFlags("archive", stderr)
	gz := fl.Bool("z", false, "compress with gzip")
	var excludes stringList
	fl.Var(&excludes, "exclude", "path relative to DIR to leave out (repeatable)")
	if err := parse(fl, args); err != nil || fl.NArg() != 1 {
		return errUsage
	}
	skip := map[string]bool{}
	for _, e := range excludes {
		e = path.Clean(strings.TrimPrefix(filepath.ToSlash(e), "./"))
		if e == "." || !filepath.IsLocal(e) {
			return fmt.Errorf("exclude %q is not a path inside DIR", e)
		}
		skip[e] = true
	}
	return writeArchive(fl.Arg(0), *gz, skip, stdout, stderr)
}

func writeArchive(dir string, gz bool, skip map[string]bool, stdout, stderr io.Writer) (err error) {
	out := stdout
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(stdout)
		out = zw
	}
	tw := tar.NewWriter(out)
	defer func() {
		if cerr := tw.Close(); err == nil {
			err = cerr
		}
		if zw != nil {
			if cerr := zw.Close(); err == nil {
				err = cerr
			}
		}
	}()
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if skip[rel] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		name := "./"
		if rel != "." {
			name = "./" + rel
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		link := ""
		switch {
		case fi.Mode().IsRegular(), fi.IsDir():
		case fi.Mode()&fs.ModeSymlink != 0:
			if link, err = os.Readlink(p); err != nil {
				return err
			}
		default:
			_, _ = fmt.Fprintf(stderr, "zeroray-tools archive: %s: %s skipped\n", name, fi.Mode().Type())
			return nil
		}
		hdr, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return err
		}
		hdr.Name = name
		if fi.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
			hdr.Name += "/"
		}
		// Numeric owners only, as on a base image without user names.
		hdr.Uname, hdr.Gname = "", ""
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		f, err := os.Open(p) // #nosec G304 G122 -- walking the directory the operator named
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		// Exactly the size in the header: a file that shrank while it was
		// read fails the archive instead of corrupting it.
		if _, err := io.CopyN(tw, f, hdr.Size); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	})
}

// runExtract replaces the contents of DIR with the archive on stdin, like
// restore.sh's former "find -delete; tar -x" in a volume pod: the old
// entries are removed, the archive is unpacked into a staging directory
// inside DIR and its entries are moved up. DIR itself (the volume root,
// owned by root or the fsGroup) is never changed. Permissions are taken from
// the archive less the umask, owners and times are not restored (tar
// --no-same-permissions -m as a non-root user). Every member must stay
// inside DIR: absolute names, ".." and writes through symbolic links that
// leave the staging directory are refused (os.Root).
func runExtract(_ context.Context, args []string, stdin io.Reader, _, stderr io.Writer) error {
	fl := newFlags("extract", stderr)
	gz := fl.Bool("z", false, "the archive is gzip compressed")
	if err := parse(fl, args); err != nil || fl.NArg() != 1 {
		return errUsage
	}
	return extract(fl.Arg(0), *gz, stdin, stderr)
}

func extract(dir string, gz bool, stdin io.Reader, stderr io.Writer) error {
	in := stdin
	if gz {
		zr, err := gzip.NewReader(stdin)
		if err != nil {
			return err
		}
		defer func() { _ = zr.Close() }()
		in = zr
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	staging, err := os.MkdirTemp(dir, ".restore.")
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(staging)
	if err != nil {
		return err
	}
	dirs, err := unpack(root, tar.NewReader(in), stderr)
	if err != nil {
		_ = root.Close()
		return err
	}
	if err := root.Close(); err != nil {
		return err
	}
	moved, err := os.ReadDir(staging)
	if err != nil {
		return err
	}
	for _, e := range moved {
		if err := os.Rename(filepath.Join(staging, e.Name()), filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	if err := os.Remove(staging); err != nil {
		return err
	}
	// Directory modes last: renaming a directory needs write permission on
	// it, and a read-only directory would also stop its own members from
	// being written.
	target, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := target.Chmod(dirs[i].name, dirs[i].perm); err != nil {
			return err
		}
	}
	return nil
}

// dirMode is a directory of the archive and the permissions it gets once
// everything is in place.
type dirMode struct {
	name string
	perm fs.FileMode
}

func memberName(raw string) (string, error) {
	name := path.Clean(strings.TrimPrefix(raw, "./"))
	if name == "." {
		return name, nil
	}
	if !filepath.IsLocal(filepath.FromSlash(name)) {
		return "", fmt.Errorf("member %q is outside the directory", raw)
	}
	return filepath.FromSlash(name), nil
}

// unpack writes the archive below root with every directory writable and
// returns the directory modes, which extract applies after moving the tree
// into place.
func unpack(root *os.Root, tr *tar.Reader, stderr io.Writer) ([]dirMode, error) {
	var dirs []dirMode
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return dirs, nil
		}
		if err != nil {
			return nil, err
		}
		name, err := memberName(hdr.Name)
		if err != nil {
			return nil, err
		}
		if name == "." {
			// The archive's root entry: the target directory stays as it is.
			continue
		}
		perm := fs.FileMode(hdr.Mode) & fs.ModePerm // #nosec G115 -- masked to the permission bits
		if dir := filepath.Dir(name); dir != "." {
			if err := root.MkdirAll(dir, 0o755); err != nil {
				return nil, err
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return nil, err
			}
			dirs = append(dirs, dirMode{name, perm &^ umask})
		case tar.TypeReg:
			f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(f, tr) // #nosec G110 -- the operator's own backup archive
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", hdr.Name, err)
			}
		case tar.TypeSymlink:
			if err := root.Symlink(hdr.Linkname, name); err != nil {
				return nil, err
			}
		case tar.TypeLink:
			target, err := memberName(hdr.Linkname)
			if err != nil || target == "." {
				return nil, fmt.Errorf("hard link %q points outside the directory", hdr.Linkname)
			}
			if err := root.Link(target, name); err != nil {
				return nil, err
			}
		default:
			_, _ = fmt.Fprintf(stderr, "zeroray-tools extract: %s: member type %q skipped\n", hdr.Name, hdr.Typeflag)
		}
	}
}
