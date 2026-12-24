import { createHash, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

const sourceSchema = z.strictObject({
  id: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/),
  type: z.string().regex(/^[a-z][a-z0-9_-]{0,31}$/),
  tokenSha256: z
    .string()
    .regex(/^[a-fA-F0-9]{64}$/)
    .transform((value) => value.toLowerCase()),
});

export const ingestionSourcesSchema = z
  .array(sourceSchema)
  .max(128)
  .superRefine((sources, context) => {
    const ids = new Set<string>();
    const digests = new Set<string>();

    for (const [index, source] of sources.entries()) {
      if (ids.has(source.id)) {
        context.addIssue({ code: 'custom', path: [index, 'id'], message: 'Duplicate source ID' });
      }
      if (digests.has(source.tokenSha256)) {
        context.addIssue({ code: 'custom', path: [index, 'tokenSha256'], message: 'Duplicate source credential' });
      }
      ids.add(source.id);
      digests.add(source.tokenSha256);
    }
  });

export type IngestionSource = z.infer<typeof sourceSchema>;

export interface TrustedSource {
  readonly id: string;
  readonly type: string;
}

const MAX_AUTHORIZATION_LENGTH = 1024;
const unknownSourceDigest = Buffer.alloc(32);

export function createSourceAuthenticator(sources: readonly IngestionSource[]) {
  const configuration = ingestionSourcesSchema.safeParse(sources);
  if (!configuration.success) {
    throw new Error('Invalid ingestion source configuration');
  }

  const registry = new Map(
    configuration.data.map(({ id, type, tokenSha256 }) => [
      id,
      { source: { id, type }, digest: Buffer.from(tokenSha256, 'hex') },
    ]),
  );

  return (authorization: string | undefined): TrustedSource | undefined => {
    if (!authorization || authorization.length > MAX_AUTHORIZATION_LENGTH) {
      return undefined;
    }

    const encoded = /^Basic +([A-Za-z0-9+/]+={0,2})$/i.exec(authorization)?.[1];
    if (!encoded) {
      return undefined;
    }

    const credentials = Buffer.from(encoded, 'base64');
    if (credentials.toString('base64') !== encoded) {
      return undefined;
    }

    const separator = credentials.indexOf(58); // ASCII colon between Basic username and password.
    if (separator <= 0 || separator === credentials.length - 1) {
      return undefined;
    }

    const username = credentials.subarray(0, separator).toString('utf8');
    const token = credentials.subarray(separator + 1);
    const digest = createHash('sha256').update(token).digest();
    const entry = registry.get(username);

    // Compare equal-length digests even when the username is unknown.
    const matches = timingSafeEqual(digest, entry?.digest ?? unknownSourceDigest);
    return matches ? entry?.source : undefined;
  };
}
