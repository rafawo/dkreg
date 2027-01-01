# Changelog

## dkreg 0.1.0

First release.

- `Client` pulls an image for a platform, with verification, resume, parallel downloads, progress and cancellation, and lists tags and repositories.
- `ImageStore` keeps images in an OCI image layout with one copy of each layer, shared between programs, with cleanup by size that leaves alone what is in use.
- `Platform` selects a Windows image by build.
- Anonymous, password and token sign-in, with the token exchange that Docker Hub and GitLab use.
- Docker (schema 2) and OCI manifests and image indexes.

## dkreg-cli 0.1.0

First release, with the `pull`, `extract`, `images`, `rm`, `prune`, `tags`, `manifest` and `catalog` commands.
