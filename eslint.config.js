import js from '@eslint/js'
import importPlugin from 'eslint-plugin-import'
import nodePlugin from 'eslint-plugin-n'
import promisePlugin from 'eslint-plugin-promise'

export default [
  {
    ignores: [
      'coverage/**',
      'doc/**',
      'jest-stare/**',
      'test-results/**',
      'tests/browser/dist/**'
    ]
  },
  js.configs.recommended,
  importPlugin.flatConfigs.recommended,
  nodePlugin.configs['flat/recommended-module'],
  promisePlugin.configs['flat/recommended'],
  {
    languageOptions: { ecmaVersion: 'latest', sourceType: 'module' },
    rules: {
      'no-console': 'off',
      'n/no-unsupported-features/node-builtins': 'off'
    }
  },
  {
    files: [
      'tests/browser/spake2-demo.js',
      'tests/browser/spake2.spec.js'
    ],
    languageOptions: {
      globals: {
        window: 'readonly'
      }
    }
  },
  {
    files: ['tests/browser/setup.js'],
    languageOptions: { globals: { process: 'readonly' } },
    rules: {
      // eslint-plugin-import 2.x cannot resolve this package's ESM-only
      // conditional export, although Node and Rollup resolve it correctly.
      'import/no-unresolved': ['error', { ignore: ['^@rollup/plugin-alias$'] }]
    }
  }
]
