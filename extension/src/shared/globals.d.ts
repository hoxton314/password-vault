// Build-time constants replaced by esbuild `define` (build.mjs). Only entry points use
// `__PVAULT_DEV__`, so the dev-only e2e hooks are removed from prod bundles as dead code.
declare const __PVAULT_DEV__: boolean;
