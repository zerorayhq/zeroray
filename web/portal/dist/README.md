`npm run build` writes the portal build to `dist/app/`, which `assets.go` embeds. This file keeps the
directory in the repository so the Go package compiles before the first build.
