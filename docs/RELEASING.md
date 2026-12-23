# Releasing

A tag builds everything and stops at a draft. A person looks at it and publishes.

## Every release

1. Set the version in `Cargo.toml`, run `cargo check`, and name the version in `CHANGELOG.md`.
2. After that is on `main` and its CI passed (to see macOS before the tag, start the `ci` workflow by hand):

   ```sh
   git switch main && git pull
   git tag v1.0.0 && git push origin v1.0.0
   ```

3. The `release` workflow makes a draft release with one archive for each system, the npm packages (`.tgz`)
   and `SHA256SUMS`. It refuses a tag that is not the version in `Cargo.toml`.
4. Try the program for your own system. Then publish the draft on GitHub.

The program for Macs with an Apple chip is built on an Intel one, because GitHub often has no other free. Nobody has started it
by then: if you can, ask somebody with such a Mac to try it before you publish.

To see that everything builds without a tag, start the `release` workflow by hand. It makes the packages and no release.

Anyone can check that the workflow built a file:

```sh
gh attestation verify heim-v1.0.0-x86_64-unknown-linux-musl.tar.gz --repo BrunoAwdd/heimdall
```

The programs are not signed for Apple or Microsoft. A browser download can be stopped by Gatekeeper or
SmartScreen; an installation with npm normally is not.

## npm, the first time

The packages are `@atcapital/heim` and one for each system, such as `@atcapital/heim-linux-x64`. npm
only lets a workflow publish a package that exists, so the first version goes up by hand:

1. The packages belong to the npm account `atcapital`. Turn on two-factor login there and keep the recovery codes somewhere safe.
2. Download the `.tgz` files of the published release into an empty folder. The programs first:

   ```sh
   npm login
   for f in atcapital-heim-[a-z]*.tgz; do npm publish "./$f" --access public; done
   npm publish ./atcapital-heim-1.0.0.tgz --access public
   ```

3. On npmjs.com, in the settings of **each** package, add a trusted publisher: GitHub Actions, repository
   `BrunoAwdd/heimdall`, workflow `npm.yml`.
4. On GitHub, add the repository variable `NPM_PUBLISH` with the value `true`. From the next release on,
   publishing the draft also publishes to npm, without any token.

## After the first npm release

- README, "Try it": put `npm install -g @atcapital/heim` first and leave `cargo install` as the other way.
- `docs/CI.md`: install the released program instead of compiling it.
