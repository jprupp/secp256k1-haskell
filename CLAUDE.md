# Instructions for Claude

## Keep the documentation up to date with every change

A change is not finished until the documentation it affects is. In the same
commit, update what the change touches:

- `README.md`: examples must still compile, and version numbers must name the
  current release.
- `CHANGELOG.md`: describe the change under the next version.
- Haddock in `src`: add it for every new declaration and fix comments the
  change made wrong.

If a change needs no documentation update, say so when you report it, with the
reason.

## How to write documentation here

Say what problem a module, type or function solves and why it is designed that
way, including the trade-offs. Write for a human reader: plain words, short
sentences, each project term defined once, no repetition across files (say it
once and link). Put new material where a reader would look for it in the
README.

## Line length

Keep every line of code under 120 columns: Haskell, tests, `package.yaml`,
cabal files, CI workflows, scripts and the code in documentation. Break long
expressions, signatures and import lists. For long strings use `unwords [...]`
or `unlines [...]`, or string gaps (a backslash at the end of one line and at
the start of the next). Split long constants such as hexadecimal test vectors
into pieces of equal width. Leave a line long only when a tool needs it on one
line (`stack.yaml.lock`, a URL), and keep such lines rare.

## Scripts

Put multi-line scripts in their own files (for CI, under `scripts/`), not
inside other files. A script that has to stay embedded gets one command per
line and a comment for each step that is not obvious.

## Checks

Build the documentation with `haskell-dev docs`; it must have no warnings
about broken markup. List the long lines with
`git ls-files '*.hs' '*.yaml' '*.cabal' '*.md' | xargs grep -n '.\{120,\}'`
and fix each one that is code and not an exception above.
