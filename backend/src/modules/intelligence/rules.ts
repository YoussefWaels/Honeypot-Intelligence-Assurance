import { z } from 'zod';

/** What a rule may look at. The attributes are captured, untrusted text. */
export interface RuleEvent {
  type: string | null;
  honeypotType: string;
  sourceId: string;
  attributes: Record<string, unknown>;
}
/** An event that counts for a rule. `value` is what must differ in a `distinct` rule. `prior` marks what must come first in a `sequence` rule. */
export interface RuleMatch {
  value?: string;
  prior?: true;
}
export type Severity = 'low' | 'medium' | 'high';
/**
 * count: enough matching events within the window. distinct: enough different values within the window.
 * sequence: one event after enough prior events within the window.
 */
export type RuleKind = 'count' | 'distinct' | 'sequence';
export const CATEGORIES = ['Password attacks', 'Access gained', 'Scanning', 'Web and FTP', 'Commands'] as const;
export interface Rule {
  key: string;
  title: string;
  category: (typeof CATEGORIES)[number];
  severity: Severity;
  kind: RuleKind;
  /** One matching event or value, such as "failed login", and several. */
  unit: string;
  units: string;
  threshold: { value: number; min: number; max: number };
  windowSeconds: number;
  /** Counts one source IP on all honeypots together instead of on each. */
  acrossHoneypots?: true;
  explanation: string;
  /** Interpretation, worded as a possibility. */ meaning: string;
  match(event: RuleEvent): RuleMatch | null;
}

/** Longer captured text is examined only up to here, which bounds the work for each event. */
const MAX_TEXT = 4096;
const text = (value: unknown): string => (typeof value === 'string' ? value.slice(0, MAX_TEXT) : '');
const given = (value: unknown): string | null => (typeof value === 'string' ? text(value) : null);
const YES: RuleMatch = Object.freeze({});
const isType = ({ type }: RuleEvent, ...types: string[]): boolean => type !== null && types.includes(type);
const cowrie = (event: RuleEvent, ...types: string[]): boolean =>
  event.honeypotType === 'cowrie' && isType(event, ...types.map((type) => `cowrie.${type}`));
const FTP_LOGIN = '2000',
  WEB_PAGE = '3000',
  WEB_LOGIN = '3001',
  WEB_METHOD = '3002',
  WEB_REDIRECT = '3003';
const canary = (event: RuleEvent, ...types: string[]): boolean =>
  event.honeypotType === 'opencanary' && isType(event, ...types);
const logdata = ({ attributes: { logdata: data } }: RuleEvent): Record<string, unknown> =>
  data && typeof data === 'object' && !Array.isArray(data) ? (data as Record<string, unknown>) : {};
/** A login with a key has no password, which is not the same as an empty one. */
const credentials = (event: RuleEvent): { username: string; password: string | null } | null =>
  cowrie(event, 'login.failed', 'login.success')
    ? { username: text(event.attributes.username), password: given(event.attributes.password) }
    : canary(event, FTP_LOGIN, WEB_LOGIN)
      ? { username: text(logdata(event).USERNAME), password: given(logdata(event).PASSWORD) }
      : null;

const once = { value: 1, min: 1, max: 1 },
  many = (value: number, max = 100): Rule['threshold'] => ({ value, min: 2, max });
const events =
  (...types: string[]) =>
  (event: RuleEvent): RuleMatch | null =>
    cowrie(event, ...types) ? YES : null;
const visits =
  (...types: string[]) =>
  (event: RuleEvent): RuleMatch | null =>
    canary(event, ...types) ? YES : null;
const inCommand =
  (...patterns: RegExp[]) =>
  (event: RuleEvent): RuleMatch | null => {
    if (!cowrie(event, 'command.input')) return null;
    const input = text(event.attributes.input);
    return patterns.some((pattern) => pattern.test(input)) ? YES : null;
  };
/** One of these programs where a command can start, with or without its folder, so a file or option with a similar name does not match. */
const START = String.raw`(?:^|[\s;&|(\x60{'"])(?:\/(?:usr\/)?(?:local\/)?s?bin\/)?`,
  END = String.raw`(?=$|[\s;&|)\x60'"<>])`;
const program = (names: string): RegExp => new RegExp(`${START}(?:${names})${END}`);
/** Only where a command begins, for a program whose name is also that of a service or package. */
const FIRST = String.raw`(?:^\s{0,20}|[\n;&|({\x60]\s{0,20}|\b(?:do|then|else|sudo|nohup|exec|setsid|timeout\s{1,20}\S{1,10})\s{1,20})(?:\/usr\/bin\/)?`;
const AUTOSTART = String.raw`\/etc\/(?:cron|init\.d|rc\.local|systemd|profile)`;

const DEFAULTS = new Set([
  'admin:admin',
  'admin:password',
  'admin:1234',
  'admin:12345',
  'admin:123456',
  'admin:',
  'root:root',
  'root:toor',
  'root:admin',
  'root:password',
  'root:1234',
  'root:12345',
  'root:123456',
  'root:',
  'administrator:administrator',
  'administrator:password',
  'user:user',
  'user:password',
  'guest:guest',
  'test:test',
  'support:support',
  'ubnt:ubnt',
  'pi:raspberry',
  'oracle:oracle',
  'postgres:postgres',
  'mysql:mysql',
  'ftp:ftp',
  'anonymous:anonymous',
  'tomcat:tomcat',
  'nagios:nagios',
  'git:git',
  'ubuntu:ubuntu',
  'vagrant:vagrant',
  'root:vizxv',
  'root:xc3511',
  'root:888888',
  'root:default',
  'cisco:cisco',
  'service:service',
  'supervisor:supervisor',
]);
const DISCOVERY = new RegExp(
  `${START}(uname|whoami|id|hostname|lscpu|free|df|lsblk|ifconfig|ip|netstat|ss|ps|top|w|who|last|nproc|uptime|lspci|dmidecode|env|printenv)${END}|(/proc/(?:cpuinfo|meminfo|version|mounts)|/etc/(?:os-release|issue|lsb-release))`,
);
const WEB_SCANNERS =
  /sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb\b|feroxbuster|wpscan|nuclei|acunetix|nessus|openvas|hydra|w3af|ffuf|whatweb|wfuzz|censys|shodan|zmap/i;
const INJECTION = [
  /'\s{0,20}(?:or|and)\s{1,20}['"\d(]/i,
  /\bunion\s{1,20}(?:all\s{1,20})?select\b/i,
  /'\s{0,20}(?:--|#|;\s{0,20}drop\b)/i,
  /<script\b/i,
  /\$\{(?:jndi|\$\{|env:|sys:)/i,
  /\(\)\s{0,20}\{[^}]{0,50};\s{0,20}\}\s{0,20};/,
  /\.\.\/\.\.\//,
  /\bxp_cmdshell\b/i,
  /\b(?:sleep|benchmark|pg_sleep)\(\d/i,
];
const SERVICES = 'firewalld|ufw|iptables|nftables|auditd|fail2ban|apparmor|clamav\\S*|rsyslog|syslog|selinux';

/** The whole rule set. Administrators can switch each rule on or off and change its numbers, but not what it looks for. */
export const RULES: readonly Rule[] = Object.freeze<Rule[]>([
  {
    key: 'repeated_failed_authentication',
    title: 'Repeated failed authentication',
    category: 'Password attacks',
    severity: 'medium',
    kind: 'count',
    unit: 'failed login',
    units: 'failed logins',
    threshold: many(5),
    windowSeconds: 60,
    explanation:
      'Counts failed Cowrie logins from one source IP on one honeypot. An alert is raised when the threshold is reached within the time window. Further failures belong to the same alert until none arrive for a full window.',
    meaning:
      'Many failed logins in a short time often come from automated password guessing. Other causes are possible, such as a wrongly configured program or a person trying old passwords.',
    match: events('login.failed'),
  },
  {
    key: 'slow_password_guessing',
    title: 'Slow password guessing',
    category: 'Password attacks',
    severity: 'medium',
    kind: 'count',
    unit: 'failed login',
    units: 'failed logins',
    threshold: many(20),
    windowSeconds: 3600,
    explanation:
      'Counts failed Cowrie logins over a long time, to find guessing that is too slow for the rule for repeated failures. A fast attack with enough failures can meet both rules.',
    meaning:
      'Spreading logins over a long time can be an attempt to stay below limits. A program that keeps using an old password looks the same.',
    match: events('login.failed'),
  },
  {
    key: 'many_user_names',
    title: 'Many user names tried',
    category: 'Password attacks',
    severity: 'medium',
    kind: 'distinct',
    unit: 'user name',
    units: 'user names',
    threshold: many(10),
    windowSeconds: 300,
    explanation:
      'Counts the different user names that one source IP uses to log in to Cowrie. Repeating a name does not count.',
    meaning: 'This can be a search for accounts that exist, or one password tried on many accounts.',
    match: (event) => {
      const name = cowrie(event, 'login.failed', 'login.success') && text(event.attributes.username);
      return name ? { value: name } : null;
    },
  },
  {
    key: 'many_passwords',
    title: 'Password list used',
    category: 'Password attacks',
    severity: 'medium',
    kind: 'distinct',
    unit: 'password',
    units: 'passwords',
    threshold: many(10),
    windowSeconds: 300,
    explanation:
      'Counts the different passwords that one source IP tries on Cowrie. Repeating a password does not count.',
    meaning:
      'Trying many passwords usually means that a program works through a list, such as common or leaked passwords.',
    match: (event) => {
      const password = cowrie(event, 'login.failed', 'login.success') && text(event.attributes.password);
      return password ? { value: password } : null;
    },
  },
  {
    key: 'default_credentials',
    title: 'Default credentials tried',
    category: 'Password attacks',
    severity: 'low',
    kind: 'count',
    unit: 'login with default credentials',
    units: 'logins with default credentials',
    threshold: { value: 1, min: 1, max: 100 },
    windowSeconds: 600,
    explanation: 'Finds logins by SSH, web or FTP with a well-known default pair, such as admin and admin.',
    meaning:
      'Malware for routers, cameras and small servers often tries factory settings first. A person who guesses does the same.',
    match: (event) => {
      const login = credentials(event);
      return login?.username &&
        login.password !== null &&
        DEFAULTS.has(`${login.username.toLowerCase()}:${login.password}`)
        ? YES
        : null;
    },
  },

  {
    key: 'login_after_failures',
    title: 'Login accepted after failures',
    category: 'Access gained',
    severity: 'high',
    kind: 'sequence',
    unit: 'failed login',
    units: 'failed logins',
    threshold: { value: 3, min: 1, max: 100 },
    windowSeconds: 600,
    explanation: 'Finds an accepted Cowrie login that follows several failed ones from the same source IP.',
    meaning: 'A password may have been guessed. A person who mistyped a password a few times looks the same.',
    match: (event) => (cowrie(event, 'login.success') ? YES : cowrie(event, 'login.failed') ? { prior: true } : null),
  },
  {
    key: 'login_accepted',
    title: 'Login accepted',
    category: 'Access gained',
    severity: 'medium',
    kind: 'count',
    unit: 'accepted login',
    units: 'accepted logins',
    threshold: { value: 1, min: 1, max: 100 },
    windowSeconds: 600,
    explanation: 'Finds every accepted Cowrie login. Nobody has a normal reason to log in to a honeypot.',
    meaning: 'Someone entered the simulated system and may go on to run commands.',
    match: events('login.success'),
  },
  {
    key: 'file_stored',
    title: 'File stored on the honeypot',
    category: 'Access gained',
    severity: 'high',
    kind: 'count',
    unit: 'stored file',
    units: 'stored files',
    threshold: { value: 1, min: 1, max: 100 },
    windowSeconds: 600,
    explanation:
      'Finds files that a visitor downloaded, uploaded or wrote in the simulated system, as recorded by Cowrie.',
    meaning: 'The file can be malware or a tool for a next step. Its content was not examined.',
    match: events('session.file_download', 'session.file_upload'),
  },

  {
    key: 'connection_burst',
    title: 'Burst of SSH connections',
    category: 'Scanning',
    severity: 'low',
    kind: 'count',
    unit: 'connection',
    units: 'connections',
    threshold: many(20),
    windowSeconds: 60,
    explanation: 'Counts connections to Cowrie, whether or not a login follows.',
    meaning:
      'Many connections in a short time can come from a scanner, a guessing program or an attempt to overload the service.',
    match: events('session.connect'),
  },
  {
    key: 'ssh_scanner',
    title: 'SSH scanning or attack tool',
    category: 'Scanning',
    severity: 'low',
    kind: 'count',
    unit: 'connection by a known tool',
    units: 'connections by a known tool',
    threshold: { value: 1, min: 1, max: 100 },
    windowSeconds: 600,
    explanation:
      'Compares the name that an SSH client gives itself with known scanners and with libraries that automated tools often use.',
    meaning:
      'The visitor is probably a program. Such libraries also have harmless uses, and a client can give any name.',
    match: (event) =>
      cowrie(event, 'client.version') &&
      /zgrab|masscan|nmap|zmap|nessus|openvas|hydra|medusa|ncrack|libssh[_-]?|paramiko|-Go(?:$|[\s'"-])|jsch|phpseclib|asyncssh|russh/i.test(
        text(event.attributes.version),
      )
        ? YES
        : null,
  },
  {
    key: 'several_honeypots',
    title: 'Several honeypots contacted',
    category: 'Scanning',
    severity: 'medium',
    kind: 'distinct',
    unit: 'honeypot',
    units: 'honeypots',
    threshold: many(2, 20),
    windowSeconds: 3600,
    acrossHoneypots: true,
    explanation:
      'Finds one source IP that contacts different honeypots. It is the only rule that counts all honeypots together.',
    meaning: 'The visitor may be searching a network for reachable systems.',
    match: (event) =>
      cowrie(event, 'session.connect') || canary(event, FTP_LOGIN, WEB_PAGE, WEB_LOGIN, WEB_REDIRECT)
        ? { value: event.sourceId }
        : null,
  },
  {
    key: 'system_discovery',
    title: 'System information collected',
    category: 'Scanning',
    severity: 'medium',
    kind: 'distinct',
    unit: 'information command',
    units: 'information commands',
    threshold: many(3, 20),
    windowSeconds: 300,
    explanation:
      'Counts the different commands that show what the system is, such as uname, whoami or reading /proc/cpuinfo. Several of them in one line count as one.',
    meaning: 'Visitors often check what kind of system they entered before they decide what to do next.',
    match: (event) => {
      const found = cowrie(event, 'command.input') && DISCOVERY.exec(text(event.attributes.input));
      return found ? { value: (found[1] ?? found[2])! } : null;
    },
  },

  {
    key: 'repeated_web_logins',
    title: 'Repeated web logins',
    category: 'Web and FTP',
    severity: 'medium',
    kind: 'count',
    unit: 'web login',
    units: 'web logins',
    threshold: many(5),
    windowSeconds: 60,
    explanation: 'Counts logins on the OpenCanary web page, which never accepts one.',
    meaning: 'Many logins in a short time often come from automated password guessing.',
    match: visits(WEB_LOGIN),
  },
  {
    key: 'repeated_ftp_logins',
    title: 'Repeated FTP logins',
    category: 'Web and FTP',
    severity: 'medium',
    kind: 'count',
    unit: 'FTP login',
    units: 'FTP logins',
    threshold: many(5),
    windowSeconds: 60,
    explanation: 'Counts logins on the OpenCanary FTP service, which never accepts one.',
    meaning: 'Many logins in a short time often come from automated password guessing.',
    match: visits(FTP_LOGIN),
  },
  {
    key: 'web_request_burst',
    title: 'Burst of web requests',
    category: 'Web and FTP',
    severity: 'low',
    kind: 'count',
    unit: 'web request',
    units: 'web requests',
    threshold: many(60),
    windowSeconds: 60,
    explanation:
      'Counts requests to the OpenCanary web page. OpenCanary does not record requests for pages that do not exist.',
    meaning: 'A person rarely opens a page this often. It can be a scanner or an attempt to overload the service.',
    match: visits(WEB_PAGE, WEB_LOGIN, WEB_METHOD, WEB_REDIRECT),
  },
  {
    key: 'web_scanner',
    title: 'Web scanning tool',
    category: 'Web and FTP',
    severity: 'medium',
    kind: 'count',
    unit: 'request by a known tool',
    units: 'requests by a known tool',
    threshold: { value: 1, min: 1, max: 100 },
    windowSeconds: 600,
    explanation: 'Compares the name that a web client gives itself with known scanning and attack tools.',
    meaning: 'Someone may be looking for weaknesses. A client can give any name, and most attackers change it.',
    match: (event) =>
      canary(event, WEB_PAGE, WEB_LOGIN, WEB_METHOD, WEB_REDIRECT) && WEB_SCANNERS.test(text(logdata(event).USERAGENT))
        ? YES
        : null,
  },
  {
    key: 'injection_attempt',
    title: 'Injection attempt',
    category: 'Web and FTP',
    severity: 'high',
    kind: 'count',
    unit: 'request with attack text',
    units: 'requests with attack text',
    threshold: { value: 1, min: 1, max: 100 },
    windowSeconds: 600,
    explanation:
      'Looks in user names, passwords and web client names for text that tries to change a database query, run a script or trigger a known weakness, such as Log4Shell or Shellshock.',
    meaning:
      'Someone may be trying to use a weakness in the software behind the login. The honeypot does not have that software.',
    match: (event) => {
      const login = credentials(event),
        agent = event.honeypotType === 'opencanary' ? text(logdata(event).USERAGENT) : '';
      return [login?.username, login?.password, agent].some(
        (value) => value && INJECTION.some((pattern) => pattern.test(value)),
      )
        ? YES
        : null;
    },
  },

  {
    key: 'download_command',
    title: 'Download command',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'download command',
    units: 'download commands',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds commands that fetch a file from another system, such as wget, curl or tftp.',
    meaning: 'After entering a system, attackers often fetch malware this way.',
    match: inCommand(program('wget|curl|tftp|ftpget|aria2c|axel|lwp-download')),
  },
  {
    key: 'program_execution',
    title: 'Attempt to run a stored program',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'execution command',
    units: 'execution commands',
    threshold: once,
    windowSeconds: 600,
    explanation:
      'Finds commands that make a file executable, start one from the current or a temporary folder, or pass text directly to a shell.',
    meaning: 'This is often the step after a download: malware is started.',
    match: inCommand(
      /\bchmod\s{1,20}(?:(?:-[Rcfv]{1,4}|--[a-z-]{1,20})\s{1,20}){0,3}(?:[0-7]{0,4}[1357][0-7]{0,2}(?![0-7])|[ugoa]{0,4}[+=][rwst]{0,4}x)/,
      /\|\s{0,20}(?:\/bin\/)?(?:ba|da|a|z|k)?sh\b/,
      /(?:^|[;&|(]\s{0,20})(?:(?:nohup|sudo|exec|(?:ba|da|a)?sh)\s{1,20}){0,3}(?:\.\/|\/(?:var\/)?tmp\/|\/dev\/shm\/)[^\s;&|]/,
    ),
  },
  {
    key: 'reverse_shell',
    title: 'Attempt to open a remote shell',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'remote shell command',
    units: 'remote shell commands',
    threshold: once,
    windowSeconds: 600,
    explanation:
      'Finds known ways to connect a shell to another system, such as /dev/tcp, nc -e or a socket in a script.',
    meaning: 'The visitor may want control of the system from outside.',
    match: inCommand(
      /\/dev\/(?:tcp|udp)\//,
      /\b(?:nc|ncat|netcat)\s[^;&|]{0,200}?-[a-z]{0,5}[ec]\s/,
      /\bmkfifo\b/,
      /\bbash\s{1,20}-i\b/,
      /\bsocat\b[^;&|]{0,200}\bexec:/i,
      /\b(?:python\d?|perl|ruby|php)\b[^\n]{0,200}(?:socket|fsockopen)/i,
    ),
  },
  {
    key: 'scheduled_persistence',
    title: 'Attempt to start automatically',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'autostart command',
    units: 'autostart commands',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds commands that make a program start by itself, through cron, services or login scripts.',
    meaning: 'Malware often does this to survive a restart.',
    match: inCommand(
      new RegExp(String.raw`${START}crontab${END}(?!(?:\s{1,20}-u\s{1,20}\S{1,40})?\s{1,20}-l\b)`),
      new RegExp(String.raw`>\s{0,20}${AUTOSTART}`),
      new RegExp(String.raw`\b(?:tee|vi|vim|nano|sed\s{1,20}-i)\s[^;&|]{0,200}${AUTOSTART}`),
      new RegExp(String.raw`\b(?:cp|mv)\s[^;&|]{0,200}\s${AUTOSTART}`),
      /\bsystemctl\s{1,20}(?:-\S{1,30}\s{1,20}){0,3}enable\b/,
      />\s{0,20}\S{0,100}\.(?:bashrc|profile|bash_profile|zshrc)\b/,
      program('update-rc\\.d|chkconfig'),
    ),
  },
  {
    key: 'ssh_key_added',
    title: 'Attempt to add an SSH key',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'SSH key command',
    units: 'SSH key commands',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds commands that write to the list of SSH keys that may log in.',
    meaning: 'An added key gives access later without a password.',
    match: inCommand(
      />\s{0,20}["']?\S{0,100}authorized_keys/,
      /\btee\b[^;&|]{0,100}authorized_keys/,
      program('ssh-copy-id'),
    ),
  },
  {
    key: 'account_change',
    title: 'Attempt to change accounts',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'account command',
    units: 'account commands',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds commands that add or change users, passwords or administrator rights.',
    meaning: 'Attackers do this to keep access or to lock others out.',
    match: inCommand(
      program('useradd|adduser|usermod|userdel|passwd|chpasswd|groupadd|visudo'),
      />\s{0,20}\/etc\/sudoers/,
    ),
  },
  {
    key: 'credential_access',
    title: 'Attempt to read credentials',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'credential command',
    units: 'credential commands',
    threshold: once,
    windowSeconds: 600,
    explanation:
      'Finds commands that name files with accounts, password hashes, private keys, cloud credentials or old commands.',
    meaning: 'Such files can open other systems. The files in the honeypot are invented.',
    match: inCommand(
      /\/etc\/(?:shadow|gshadow|passwd|master\.passwd)\b/,
      /\bid_(?:rsa|dsa|ecdsa|ed25519)\b/,
      /\.aws\/credentials|\.docker\/config\.json|\.git-credentials|\.pgpass|\.netrc|\.kube\/config/,
      /\b(?:cat|less|more|head|tail|grep|cp)\b[^;&|]{0,100}_history\b/,
    ),
  },
  {
    key: 'trace_removal',
    title: 'Attempt to remove traces',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'trace removal command',
    units: 'trace removal commands',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds commands that clear the command history or delete or empty log files.',
    meaning:
      'The visitor may want to hide what was done. Cowrie keeps its own record, which these commands cannot reach.',
    match: inCommand(
      /\bhistory\s{1,20}-[a-z]{0,3}c/,
      /\bunset\s{1,20}HIST/,
      /\bHISTFILE=/,
      /\bHIST(?:FILE)?SIZE=0/,
      /\brm\s[^;&|]{0,200}(?:\/var\/log|_history\b)/,
      />\s{0,20}(?:\/var\/log\/|\S{0,100}_history\b)/,
      /\btruncate\b[^;&|]{0,200}\/var\/log/,
      program('shred'),
    ),
  },
  {
    key: 'protection_disabled',
    title: 'Attempt to switch off protection',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'command against protection',
    units: 'commands against protection',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds commands that clear firewall rules or stop security and logging services.',
    meaning: 'This can prepare further steps that would otherwise be blocked or recorded.',
    match: inCommand(
      /\bip6?tables\s{1,20}(?:-t\s{1,20}\S{1,20}\s{1,20})?(?:-F|-X|--flush)\b/,
      /\bnft\s{1,20}flush\b/,
      /\bufw\s{1,20}disable\b/,
      /\bsetenforce\s{1,20}(?:0|permissive)\b/i,
      /\bSELINUX=(?:disabled|permissive)\b/,
      new RegExp(`\\bsystemctl\\s{1,20}(?:stop|disable|mask)\\s{1,20}(?:-\\S{1,30}\\s{1,20}){0,3}(?:${SERVICES})\\b`),
      new RegExp(`\\bservice\\s{1,20}(?:${SERVICES})\\s{1,20}stop\\b`),
      new RegExp(`\\/etc\\/init\\.d\\/(?:${SERVICES})\\s{1,20}stop\\b`),
    ),
  },
  {
    key: 'crypto_mining',
    title: 'Cryptocurrency mining',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'mining command',
    units: 'mining commands',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds names of known mining programs and addresses of mining pools in commands.',
    meaning: 'The visitor may want to use the system to earn money, or to stop a competing miner.',
    match: inCommand(
      /xmrig|minerd\b|cpuminer|ccminer|ethminer|kdevtmpfsi|kinsing|cryptonight|randomx|stratum\+(?:tcp|ssl)|nicehash|minexmr|nanopool|supportxmr/i,
    ),
  },
  {
    key: 'destructive_command',
    title: 'Destructive command',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'destructive command',
    units: 'destructive commands',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds commands that delete a whole system folder, overwrite a disk or exhaust the system.',
    meaning: 'The visitor may want to cause damage. The simulated system cannot be damaged.',
    match: inCommand(
      /\brm\s{1,20}(?:-[-a-zA-Z]{1,30}\s{1,20}){1,5}\/(?:\*|$|[\s;&|]|(?:bin|boot|etc|home|lib|lib64|opt|root|sbin|usr|var)\/?\*?(?:$|[\s;&|]))/,
      program('mkfs(?:\\.\\w{1,10})?|wipefs'),
      /\bdd\s[^;&|]{0,200}\bof=\/dev\/(?:sd|hd|vd|xvd|nvme|mmcblk)/,
      />\s{0,20}\/dev\/(?:sd|hd|vd|xvd|nvme)/,
      /:\s{0,5}\(\)\s{0,5}\{\s{0,5}:\s{0,5}\|/,
    ),
  },
  {
    key: 'botnet_probe',
    title: 'Botnet check',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'botnet command',
    units: 'botnet commands',
    threshold: once,
    windowSeconds: 600,
    explanation:
      'Finds BusyBox called with an invented name in capital letters. Mirai and similar malware use the answer to recognize a real device.',
    meaning: 'The visitor is probably malware that spreads to routers, cameras and similar devices.',
    match: inCommand(/\bbusybox\s{1,20}[A-Z]{3,12}\b/),
  },
  {
    key: 'attack_on_others',
    title: 'Attempt to reach other systems',
    category: 'Commands',
    severity: 'high',
    kind: 'count',
    unit: 'command against other systems',
    units: 'commands against other systems',
    threshold: once,
    windowSeconds: 600,
    explanation: 'Finds commands that log in to or scan other systems, such as ssh, telnet or nmap.',
    meaning: 'The visitor may want to use this system to attack others. The honeypot has no way out of its network.',
    match: inCommand(
      program('telnet|nmap|masscan|zmap|hydra|hping3|medusa'),
      new RegExp(String.raw`${FIRST}(?:ssh|sshpass)\s{1,20}(?!-V\b)\S`),
    ),
  },
]);

const byKey = new Map(RULES.map((rule) => [rule.key, rule]));
export const ruleByKey = (key: string): Rule | undefined => byKey.get(key);

export interface RuleSettings {
  enabled: boolean;
  threshold: number;
  windowSeconds: number;
}
export const settingsSchemaFor = ({ threshold }: Pick<Rule, 'threshold'>): z.ZodType<RuleSettings> =>
  z.strictObject({
    enabled: z.boolean(),
    threshold: z.number().int().min(threshold.min).max(threshold.max),
    windowSeconds: z.number().int().min(1).max(86_400),
  });
export const defaultSettings = (rule: Rule): RuleSettings => ({
  enabled: true,
  threshold: rule.threshold.value,
  windowSeconds: rule.windowSeconds,
});

/** What must happen, without captured text. */
export function conditionOf(rule: Rule, threshold: number, windowSeconds: number): string {
  const within = `within ${windowSeconds} second${windowSeconds === 1 ? '' : 's'}`;
  if (rule.kind === 'sequence') return `an accepted login after ${threshold} or more ${rule.units} ${within}`;
  if (rule.kind === 'distinct') return `${threshold} different ${rule.units} ${within}`;
  return threshold === 1 ? `1 ${rule.unit}` : `${threshold} ${rule.units} ${within}`;
}
