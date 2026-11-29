## What this changes

## How it was checked

- [ ] `npm run typecheck`, `npm run lint`, `npm test` and `npm run smoke` pass
- [ ] New test values are assembled at run time (`src/test-values.ts`), with no key-shaped literal in the diff

## If it adds something to the report

Which fixed thing is the new text checked against (the program list, a sensitive path class, a host name, a
name that passes `displayName`)? Text taken from a command line or a configuration value is not shown as it is.
