#!/bin/sh
set -eu
: "$SSO_REGISTRY" "$SSO_RELEASE_KEY" "$SSO_RELEASE_PUBKEY" "$GITHUB_SHA"
test "$GITHUB_SHA" = "$(git rev-parse HEAD)"
test -z "$(git status --porcelain --untracked-files=no)"
mkdir -p artifacts
: > artifacts/release.manifest
for component in app web; do
    source="sso-php-$component:latest"
    destination="$SSO_REGISTRY/$component:$GITHUB_SHA"
    sbom="artifacts/sso-php-$component.spdx.json"
    test -s "$sbom"
    docker tag "$source" "$destination"
    docker push "$destination"
    ref=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$destination" |
        grep -F "$SSO_REGISTRY/$component@sha256:")
    test "$(docker image inspect --format '{{.Id}}' "$source")" = "$(docker image inspect --format '{{.Id}}' "$ref")"
    cosign sign --yes --key "$SSO_RELEASE_KEY" "$ref"
    cosign attest --yes --key "$SSO_RELEASE_KEY" --predicate "$sbom" --type spdxjson "$ref"
    cosign verify --key "$SSO_RELEASE_PUBKEY" "$ref" >/dev/null
    printf '%s=%s\n' "$component" "$ref" >> artifacts/release.manifest
done
printf 'commit=%s\n' "$GITHUB_SHA" >> artifacts/release.manifest
cosign sign-blob --yes --key "$SSO_RELEASE_KEY" --bundle artifacts/release.bundle artifacts/release.manifest
