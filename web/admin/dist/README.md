`npm run build` writes the admin UI build to `dist/app/`, which `assets.go` embeds. This file keeps the
directory in the repository so the Go package compiles before the first build.
