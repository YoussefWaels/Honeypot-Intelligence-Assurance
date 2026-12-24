import type { HoneypotInstance } from './model.js';

/** The two existing laboratory honeypots, as defined in infrastructure/compose.yaml and their configuration files. */
export const labInstances: readonly HoneypotInstance[] = [
  {
    instanceId: 'cowrie-lab',
    name: 'Cowrie laboratory',
    honeypotType: 'cowrie',
    managementMode: 'managed',
    sourceId: 'cowrie-lab',
    connection: { host: 'cowrie', network: 'cowrie_lab' },
    expectedServices: [{ name: 'ssh', protocol: 'tcp', port: 2222 }],
  },
  {
    instanceId: 'opencanary-lab',
    name: 'OpenCanary laboratory',
    honeypotType: 'opencanary',
    managementMode: 'managed',
    sourceId: 'opencanary-lab',
    connection: { host: 'opencanary', network: 'opencanary_lab' },
    expectedServices: [
      { name: 'http', protocol: 'tcp', port: 8080 },
      { name: 'ftp', protocol: 'tcp', port: 2121 },
    ],
  },
];
