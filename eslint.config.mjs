export default [
    {
        files: ['certinfo.js', 'test.js'],
        languageOptions: {
            ecmaVersion: 2020,
            sourceType: 'commonjs',
            globals: {
                require: 'readonly',
                module: 'writable',
                Buffer: 'readonly',
                process: 'readonly',
                console: 'readonly',
            },
        },
        rules: {
            'no-unused-vars': ['error', { caughtErrors: 'none' }],
            'no-undef': 'error',
            indent: ['error', 4, { outerIIFEBody: 0 }],
            'linebreak-style': ['error', 'unix'],
            'no-trailing-spaces': ['error'],
            'eol-last': ['error', 'always'],
            semi: ['warn', 'always'],
            quotes: ['error', 'single', { avoidEscape: true }],
        },
    },
];
