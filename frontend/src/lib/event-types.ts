import { visibleText } from '@/components/captured';

/** Plain names for the event types that both honeypots write. The recorded type is always shown in the event's details. */
const NAMES: Readonly<Record<string, string>> = {
  'cowrie.session.connect': 'Connection opened',
  'cowrie.session.closed': 'Connection closed',
  'cowrie.login.failed': 'Login failed',
  'cowrie.login.success': 'Login accepted',
  'cowrie.command.input': 'Command run',
  'cowrie.command.failed': 'Command not found',
  'cowrie.command.success': 'Command found',
  'cowrie.session.file_download': 'File downloaded',
  'cowrie.session.file_upload': 'File uploaded',
  'cowrie.client.version': 'Client version',
  'cowrie.client.kex': 'Key exchange',
  'cowrie.client.size': 'Terminal size',
  'cowrie.client.fingerprint': 'Key fingerprint',
  'cowrie.session.params': 'Session settings',
  'cowrie.log.closed': 'Terminal log saved',
  1001: 'Honeypot started',
  2000: 'FTP login attempt',
  2001: 'FTP login started',
  3000: 'Page requested',
  3001: 'Web login attempt',
  3002: 'Unusual web request',
  3003: 'Page redirected',
};
/** An unknown type is shown as it was recorded. */
export const eventTypeName = (type: string): string => (Object.hasOwn(NAMES, type) ? NAMES[type]! : visibleText(type));
/** With the recorded type, for lists where two names could be alike. */
export const eventTypeOption = (type: string): string =>
  Object.hasOwn(NAMES, type) ? `${NAMES[type]} (${type})` : visibleText(type);
const SERVICES: Readonly<Record<string, string>> = { ssh: 'SSH', telnet: 'Telnet', http: 'HTTP', ftp: 'FTP' };
export const serviceName = (service: string): string =>
  Object.hasOwn(SERVICES, service) ? SERVICES[service]! : visibleText(service);
