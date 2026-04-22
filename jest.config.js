/** @type {import('jest').Config} */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  testMatch: ['**/tests/**/*.test.ts'],
  collectCoverageFrom: ['apps/**/*.ts', 'tools/**/*.ts', '!**/*.d.ts'],
  testTimeout: 30000,
};
