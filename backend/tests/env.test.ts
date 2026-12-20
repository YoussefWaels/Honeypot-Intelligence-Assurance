import { describe, expect, it } from 'vitest';
import { validateEnvironment } from '../src/config/env.js';

describe('environment validation', () => {
  it('defaults to local development settings', () => {
    expect(validateEnvironment({})).toEqual({
      success: true,
      data: {
        NODE_ENV: 'development',
        HOST: '127.0.0.1',
        PORT: 3000,
        LOG_LEVEL: 'info',
      },
    });
  });

  it('parses a configured port as a number', () => {
    expect(validateEnvironment({ PORT: '8080' })).toMatchObject({
      success: true,
      data: { PORT: 8080 },
    });
  });

  it.each([
    { PORT: 'invalid' },
    { PORT: '65536' },
    { PORT: '0' },
    { HOST: '' },
    { NODE_ENV: 'invalid' },
    { LOG_LEVEL: 'invalid' },
  ])('rejects invalid configuration %j', (environment) => {
    expect(validateEnvironment(environment).success).toBe(false);
  });
});
