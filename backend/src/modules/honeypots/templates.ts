import { randomBytes } from 'node:crypto';
import type { HoneypotInstance } from '../assurance/model.js';

/** Besides the two laboratory honeypots. The laptop has 8 GB of memory, of which Docker can use 6 GB. */
export const MAX_ADDED_HONEYPOTS = 2;

export interface HoneypotTemplate {
  key: 'ssh-server' | 'web-server' | 'file-server' | 'web-and-file-server';
  title: string;
  description: string;
  honeypotType: HoneypotInstance['honeypotType'];
  services: HoneypotInstance['expectedServices'];
}
const http = { name: 'http', protocol: 'tcp', port: 8080 } as const,
  ftp = { name: 'ftp', protocol: 'tcp', port: 2121 } as const;
/** The only honeypots that can be created. infrastructure/honeypots/manage.py turns the type and services into containers. */
export const TEMPLATES: readonly HoneypotTemplate[] = [
  {
    key: 'ssh-server',
    title: 'SSH server',
    description: 'Pretends to be a Linux server that people sign in to remotely. It records logins and typed commands.',
    honeypotType: 'cowrie',
    services: [{ name: 'ssh', protocol: 'tcp', port: 2222 }],
  },
  {
    key: 'web-server',
    title: 'Web server',
    description: 'Pretends to be a website with a login page. It records visits and login attempts.',
    honeypotType: 'opencanary',
    services: [http],
  },
  {
    key: 'file-server',
    title: 'File server',
    description: 'Pretends to be a server for sharing files (FTP). It records login attempts.',
    honeypotType: 'opencanary',
    services: [ftp],
  },
  {
    key: 'web-and-file-server',
    title: 'Web and file server',
    description: 'Both a website with a login page and a file server (FTP), in one honeypot.',
    honeypotType: 'opencanary',
    services: [http, ftp],
  },
];
export const templateByKey = (key: string): HoneypotTemplate | undefined =>
  TEMPLATES.find((template) => template.key === key);

/** Also used as the names of its containers, networks and event source, so nothing in it comes from the person. */
export const newInstanceId = (template: HoneypotTemplate): string =>
  `${template.key}-${randomBytes(2).toString('hex')}`;
export const instanceFrom = (template: HoneypotTemplate, instanceId: string, name: string): HoneypotInstance => ({
  instanceId,
  name,
  honeypotType: template.honeypotType,
  managementMode: 'managed',
  sourceId: instanceId,
  connection: { host: instanceId, network: instanceId },
  expectedServices: template.services.map((service) => ({ ...service })),
});
