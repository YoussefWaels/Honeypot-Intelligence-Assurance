import { randomUUID } from 'node:crypto';
import type pg from 'pg';
import type { HoneypotInstance } from '../assurance/model.js';
import { millis } from '../database/sql.js';
import { instanceFrom, MAX_ADDED_HONEYPOTS, newInstanceId, templateByKey } from './templates.js';

/** What can be asked of an existing honeypot. */
export const HONEYPOT_ACTIONS = ['start', 'stop', 'restart', 'remove'] as const;
export type HoneypotAction = (typeof HONEYPOT_ACTIONS)[number];
/** A request nobody carried out by then is abandoned, so that a honeypot does not stop or disappear long after somebody asked. */
export const OPERATION_TTL_SECONDS = 600;
/** An operation that takes longer was interrupted, for example because the runner's window was closed. */
export const OPERATION_LIMIT_SECONDS = 900;

export interface HoneypotOperation {
  operationId: string;
  instanceId: string;
  action: 'create' | HoneypotAction;
  /** Only for a creation. */
  template: string | null;
  name: string | null;
  requestedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  state: 'pending' | 'running' | 'succeeded' | 'failed' | 'expired';
  /** A fixed code; null unless it failed. */
  reason: string | null;
}
export interface RegisteredHoneypot extends Pick<HoneypotInstance, 'instanceId' | 'name' | 'honeypotType'> {
  /** Null for the two laboratory honeypots, which are defined in the Compose file. */
  template: string | null;
  removedAt: string | null;
  /** The last one that was carried out, which says whether the honeypot should be running. */
  last: HoneypotOperation | null;
  /** The last one that was asked for, in any state. */
  latest: HoneypotOperation | null;
}
/** What the runner has to carry out. */
export interface ClaimedOperation {
  operationId: string;
  action: HoneypotOperation['action'];
  template: string | null;
  instance: HoneypotInstance;
}

export type HoneypotErrorCode =
  'not_found' | 'operation_in_progress' | 'honeypot_limit_reached' | 'name_in_use' | 'not_running';
export class HoneypotError extends Error {
  constructor(readonly code: HoneypotErrorCode) {
    super(code);
  }
}

const late =
  "o.state = 'running' AND clock_timestamp() >= o.claimed_at + interval '" + OPERATION_LIMIT_SECONDS + " seconds'";
const columns = `o.operation_id::text AS "operationId", o.instance_id AS "instanceId", o.action, o.template, o.name, ${millis('o.requested_at')} AS "requestedAt", ${millis('o.claimed_at')} AS "startedAt", ${millis('o.finished_at')} AS "finishedAt",
  CASE WHEN o.state = 'pending' AND clock_timestamp() >= o.expires_at THEN 'expired' WHEN ${late} THEN 'failed' ELSE o.state END AS state, CASE WHEN ${late} THEN 'interrupted' ELSE o.reason END AS reason`;
/** Waiting or being carried out, and neither abandoned nor interrupted. */
const active = `((o.state = 'pending' AND clock_timestamp() < o.expires_at) OR (o.state = 'running' AND NOT (${late})))`;

/** Requests are recorded here; infrastructure/honeypots/manage.py carries them out on the Docker host. */
export class HoneypotOperationRepository {
  constructor(private readonly pool: Pick<pg.Pool, 'connect' | 'query'>) {}

  /** One change at a time, so that two requests cannot both pass the same check. */
  private async locked<T>(work: (client: pg.PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT pg_advisory_xact_lock(hashtext('hia_honeypot_operations'))");
      const result = await work(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }
  private async insert(
    client: pg.PoolClient,
    instanceId: string,
    action: HoneypotOperation['action'],
    template: string | null = null,
    name: string | null = null,
  ): Promise<HoneypotOperation> {
    await client.query(
      "UPDATE hia.honeypot_operations SET state = 'expired' WHERE state = 'pending' AND clock_timestamp() >= expires_at",
    );
    const id = randomUUID();
    await client.query(
      `INSERT INTO hia.honeypot_operations (operation_id, instance_id, action, template, name, expires_at)
      VALUES ($1, $2, $3, $4, $5, clock_timestamp() + $6::integer * interval '1 second')`,
      [id, instanceId, action, template, name, OPERATION_TTL_SECONDS],
    );
    return (await client.query(`SELECT ${columns} FROM hia.honeypot_operations o WHERE o.operation_id = $1`, [id]))
      .rows[0] as HoneypotOperation;
  }
  create(templateKey: string, name: string): Promise<HoneypotOperation> {
    return this.locked(async (client) => {
      const template = templateByKey(templateKey);
      if (!template) throw new HoneypotError('not_found');
      const has = async (sql: string, values: unknown[] = []): Promise<boolean> =>
        !!(await client.query(sql, values)).rowCount;
      if (await has(`SELECT 1 FROM hia.honeypot_operations o WHERE o.action = 'create' AND ${active}`))
        throw new HoneypotError('operation_in_progress');
      const added = await client.query(
        'SELECT count(*)::int AS n FROM hia.honeypot_instances WHERE template IS NOT NULL AND removed_at IS NULL',
      );
      if (added.rows[0].n >= MAX_ADDED_HONEYPOTS) throw new HoneypotError('honeypot_limit_reached');
      if (
        await has('SELECT 1 FROM hia.honeypot_instances WHERE removed_at IS NULL AND lower(name) = lower($1)', [name])
      )
        throw new HoneypotError('name_in_use');
      // An ID is never used twice, because the events of a removed honeypot keep it.
      let instanceId = newInstanceId(template);
      while (
        await has(
          'SELECT 1 FROM hia.honeypot_instances WHERE instance_id = $1 OR source_id = $1 UNION ALL SELECT 1 FROM hia.honeypot_operations WHERE instance_id = $1',
          [instanceId],
        )
      )
        instanceId = newInstanceId(template);
      return this.insert(client, instanceId, 'create', template.key, name);
    });
  }
  /** Only for honeypots that this project runs; the runner does not know any other. */
  request(instanceId: string, action: HoneypotAction): Promise<HoneypotOperation> {
    return this.locked(async (client) => {
      if (
        !(
          await client.query(
            "SELECT 1 FROM hia.honeypot_instances WHERE instance_id = $1 AND management_mode = 'managed' AND removed_at IS NULL",
            [instanceId],
          )
        ).rowCount
      )
        throw new HoneypotError('not_found');
      if (
        (
          await client.query(`SELECT 1 FROM hia.honeypot_operations o WHERE o.instance_id = $1 AND ${active}`, [
            instanceId,
          ])
        ).rowCount
      )
        throw new HoneypotError('operation_in_progress');
      return this.insert(client, instanceId, action);
    });
  }
  /** Newest first. */
  async list(limit: number): Promise<HoneypotOperation[]> {
    return (
      await this.pool.query(
        `SELECT ${columns} FROM hia.honeypot_operations o ORDER BY o.requested_at DESC, o.operation_id DESC LIMIT $1`,
        [limit],
      )
    ).rows as HoneypotOperation[];
  }
  /** Every honeypot that was ever registered, including removed ones, because their events stay. */
  async registered(): Promise<RegisteredHoneypot[]> {
    const { rows } = await this.pool
      .query(`SELECT i.instance_id AS "instanceId", i.name, i.honeypot_type AS "honeypotType", i.template, ${millis('i.removed_at')} AS "removedAt",
        (SELECT to_jsonb(l) FROM (SELECT ${columns} FROM hia.honeypot_operations o WHERE o.instance_id = i.instance_id AND o.state = 'succeeded' ORDER BY o.finished_at DESC, o.operation_id DESC LIMIT 1) l) AS last,
        (SELECT to_jsonb(l) FROM (SELECT ${columns} FROM hia.honeypot_operations o WHERE o.instance_id = i.instance_id ORDER BY o.requested_at DESC, o.operation_id DESC LIMIT 1) l) AS latest
      FROM hia.honeypot_instances i ORDER BY i.instance_id`);
    return rows as RegisteredHoneypot[];
  }
  /** Takes the oldest request, unless one is being carried out. A honeypot that is being assessed has to wait. */
  claim(): Promise<ClaimedOperation | null> {
    return this.locked(async (client) => {
      await client.query(
        "UPDATE hia.honeypot_operations SET state = 'expired' WHERE state = 'pending' AND clock_timestamp() >= expires_at",
      );
      await client.query(
        `UPDATE hia.honeypot_operations o SET state = 'failed', reason = 'interrupted', finished_at = clock_timestamp() WHERE ${late}`,
      );
      const next = (
        await client.query(`UPDATE hia.honeypot_operations SET state = 'running', claimed_at = clock_timestamp()
        WHERE NOT EXISTS (SELECT 1 FROM hia.honeypot_operations WHERE state = 'running') AND operation_id = (SELECT operation_id FROM hia.honeypot_operations o WHERE state = 'pending'
          AND NOT EXISTS (SELECT 1 FROM hia.assessments a WHERE a.instance_id = o.instance_id AND a.state = 'running' AND clock_timestamp() < a.expires_at) ORDER BY requested_at, operation_id LIMIT 1)
        RETURNING operation_id::text AS "operationId", instance_id AS "instanceId", action, template, name`)
      ).rows[0] as Pick<HoneypotOperation, 'operationId' | 'instanceId' | 'action' | 'template' | 'name'> | undefined;
      if (!next) return null;
      const { operationId, instanceId, action, name } = next;
      if (action === 'create')
        return {
          operationId,
          action,
          template: next.template,
          instance: instanceFrom(templateByKey(next.template!)!, instanceId, name!),
        };
      const instance = (
        await client.query(
          `SELECT template, jsonb_build_object('instanceId', instance_id, 'name', name, 'honeypotType', honeypot_type, 'managementMode', management_mode, 'sourceId', source_id,
        'connection', connection, 'expectedServices', expected_services) AS instance FROM hia.honeypot_instances WHERE instance_id = $1`,
          [instanceId],
        )
      ).rows[0] as { template: string | null; instance: HoneypotInstance };
      return { operationId, action, ...instance };
    });
  }
  /** Records the result together with its effect: a created honeypot becomes registered, and a removed one is no longer listed. */
  finish(operationId: string, reason: string | null): Promise<void> {
    return this.locked(async (client) => {
      const done = (
        await client.query(
          `UPDATE hia.honeypot_operations SET state = $2, reason = $3, finished_at = clock_timestamp() WHERE operation_id = $1 AND state = 'running'
        RETURNING instance_id AS "instanceId", action, template, name`,
          [operationId, reason === null ? 'succeeded' : 'failed', reason],
        )
      ).rows[0] as Pick<HoneypotOperation, 'instanceId' | 'action' | 'template' | 'name'> | undefined;
      if (!done) throw new HoneypotError('not_running');
      if (reason !== null) return;
      if (done.action === 'create') {
        const i = instanceFrom(templateByKey(done.template!)!, done.instanceId, done.name!);
        await client.query(
          `INSERT INTO hia.honeypot_instances (instance_id, name, honeypot_type, management_mode, source_id, connection, expected_services, template)
          VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8)`,
          [
            i.instanceId,
            i.name,
            i.honeypotType,
            i.managementMode,
            i.sourceId,
            JSON.stringify(i.connection),
            JSON.stringify(i.expectedServices),
            done.template,
          ],
        );
      } else if (done.action === 'remove') {
        await client.query(
          'UPDATE hia.honeypot_instances SET removed_at = clock_timestamp() WHERE instance_id = $1 AND removed_at IS NULL',
          [done.instanceId],
        );
        await client.query(
          "UPDATE hia.assessment_requests SET state = 'expired' WHERE instance_id = $1 AND state = 'pending'",
          [done.instanceId],
        );
      }
    });
  }
}
