import pino, { type LevelWithSilent } from 'pino';

export function createLogger(level: LevelWithSilent = 'info') {
  return pino({ level });
}
