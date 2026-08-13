/**
 * Loaded as the FIRST import of every test file. ES modules evaluate their
 * imports before the module body, so setting NODE_ENV here is the only
 * reliable way to point src/config.js at the test database on every platform.
 */
process.env.NODE_ENV = 'test';
