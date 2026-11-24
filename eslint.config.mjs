import tseslint from "typescript-eslint";

export default tseslint.config({
  files: ["**/*.ts", "**/*.tsx"],
  ignores: ["dist/**", "node_modules/**", ".claude/**", ".memoire/**"],
  extends: [...tseslint.configs.recommended],
});
