# Console guidelines

- The SPA presents state and requests actions through `/api/v1`; it contains no
  secrets, scope policy, or business logic.
- Import API models from `src/generated/api.ts`. Do not duplicate FastAPI response
  types or route definitions manually.
- `dist/` is ephemeral and untracked. Vite builds it into the application image.
- Displayed version and commit data come from `/api/v1/system/status`, never from
  `package.json` or hard-coded constants.
- For visual changes, run tests, type checking, and the production build. Verify
  desktop and laptop layouts, including loading, empty, and error states.
