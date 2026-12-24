import type { ReadStream } from 'node:tty';

type Terminal = Pick<ReadStream, 'setRawMode' | 'on' | 'off' | 'resume' | 'pause'>;
let pending = '';

/** Reads one line without showing it. Ctrl+C or Ctrl+D cancels. */
export function promptHidden(
  label: string,
  input: Terminal = process.stdin,
  write: (text: string) => void = (text) => {
    process.stdout.write(text);
  },
): Promise<string> {
  return new Promise((resolve, reject) => {
    let line = '';
    const finish = (error?: Error): void => {
      input.off('data', onData);
      input.setRawMode(false);
      input.pause();
      write('\n');
      if (error) reject(error);
      else resolve(line);
    };
    const onData = (data: Buffer | string): void => {
      const characters = [...(pending + data.toString())];
      pending = '';
      for (const [index, character] of characters.entries()) {
        // Text pasted after the line end answers the next prompt.
        if (character === '\r' || character === '\n') {
          pending = characters.slice(index + 1).join('');
          finish();
          return;
        }
        if (character === '\u0003' || character === '\u0004') {
          finish(new Error('Cancelled'));
          return;
        }
        if (character === '\u007f' || character === '\b') line = [...line].slice(0, -1).join('');
        else if (character >= ' ') line += character;
      }
    };
    write(label);
    input.setRawMode(true);
    input.resume();
    input.on('data', onData);
    if (pending) onData('');
  });
}
