import { describe, expect, it } from 'vitest';
import { validateEnvironment } from '../src/config/env.js';

const source = { id: 'cowrie-lab', type: 'cowrie', tokenSha256: 'a'.repeat(64) };
const sourceRegistry = JSON.stringify([source]);

describe('environment validation', () => {
  it('requires complete bounded non-admin database configuration', () => {
    expect(validateEnvironment({ DATABASE_HOST: 'postgres' }).success).toBe(false);
    const db = {
      DATABASE_HOST: 'postgres',
      DATABASE_NAME: 'hia',
      DATABASE_USER: 'hia_app',
      DATABASE_PASSWORD_FILE: '/secret',
    };
    expect(validateEnvironment(db).success).toBe(true);
    expect(validateEnvironment({ ...db, DATABASE_USER: 'hia_admin' }).success).toBe(false);
    expect(validateEnvironment({ ...db, DATABASE_POOL_MAX: '6' }).success).toBe(false);
  });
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

  it('enables RabbitMQ with a source registry and a loopback listener', () => {
    expect(
      validateEnvironment({
        INGESTION_SINK: 'rabbitmq',
        INGESTION_SOURCES: sourceRegistry,
        HOST: '127.0.0.1',
        RABBITMQ_HOST: 'rabbitmq',
        RABBITMQ_USER: 'hia-app',
        RABBITMQ_VHOST: 'hia',
        RABBITMQ_PASSWORD_FILE: '/run/password',
      }),
    ).toMatchObject({
      success: true,
      data: { INGESTION_SINK: 'rabbitmq', INGESTION_SOURCES: [source] },
    });
  });

  it('allows a configured registry and a disabled sink', () => {
    expect(validateEnvironment({ INGESTION_SOURCES: sourceRegistry, INGESTION_SINK: 'disabled' }).success).toBe(true);
  });

  it('requires a complete RabbitMQ configuration and accepts a file-based password', () => {
    expect(validateEnvironment({ RABBITMQ_HOST: 'rabbitmq' }).success).toBe(false);
    expect(validateEnvironment({ RABBITMQ_PORT: '5672' }).success).toBe(false);
    expect(
      validateEnvironment({
        RABBITMQ_HOST: 'rabbitmq',
        RABBITMQ_USER: 'hia-app',
        RABBITMQ_VHOST: 'hia',
        RABBITMQ_PASSWORD_FILE: '/run/password',
        RABBITMQ_PORT: '5672',
      }).success,
    ).toBe(true);
  });

  it('allows TLS RabbitMQ ingestion with a file-based source registry', () => {
    expect(
      validateEnvironment({
        NODE_ENV: 'production',
        HOST: '0.0.0.0',
        INGESTION_SINK: 'rabbitmq',
        INGESTION_SOURCES_FILE: '/run/sources.json',
        TLS_CERT_FILE: '/run/server.pem',
        TLS_KEY_FILE: '/run/server-key.pem',
        RABBITMQ_HOST: 'rabbitmq',
        RABBITMQ_USER: 'hia-app',
        RABBITMQ_VHOST: 'hia',
        RABBITMQ_PASSWORD_FILE: '/run/password',
      }).success,
    ).toBe(true);
  });

  it.each([
    { INGESTION_SINK: 'unknown' },
    { INGESTION_SINK: 'laboratory' },
    { INGESTION_SINK: 'laboratory', INGESTION_SOURCES: sourceRegistry, NODE_ENV: 'production' },
    { INGESTION_SINK: 'laboratory', INGESTION_SOURCES: sourceRegistry, HOST: '0.0.0.0' },
    { INGESTION_SINK: 'laboratory', INGESTION_SOURCES: '[]' },
    { INGESTION_SOURCES: 'not-json' },
    { INGESTION_SOURCES: JSON.stringify([{ ...source, tokenSha256: 'not-a-digest' }]) },
    { INGESTION_SOURCES: JSON.stringify([source, { ...source, tokenSha256: 'b'.repeat(64) }]) },
    { INGESTION_SOURCES: JSON.stringify([source, { ...source, id: 'cowrie-second', tokenSha256: 'A'.repeat(64) }]) },
    { TLS_CERT_FILE: '/run/server.pem' },
    { TLS_KEY_FILE: '/run/key.pem' },
    { INGESTION_SOURCES: sourceRegistry, INGESTION_SOURCES_FILE: '/run/sources.json' },
    { INGESTION_LAB_REPORT: 'enabled', INGESTION_SINK: 'laboratory', INGESTION_SOURCES: sourceRegistry },
    { INGESTION_LAB_REPORT: 'enabled', TLS_CERT_FILE: '/run/server.pem', TLS_KEY_FILE: '/run/key.pem' },
  ])('rejects unsafe or malformed ingestion configuration', (environment) => {
    expect(validateEnvironment(environment).success).toBe(false);
  });
});
