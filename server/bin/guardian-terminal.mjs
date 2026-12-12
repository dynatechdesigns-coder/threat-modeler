const PALETTE = {
  brand: '36',
  muted: '90',
  path: '94',
  critical: '1;31',
  high: '91',
  medium: '33',
  low: '94',
  success: '32',
  warning: '33',
  error: '31',
};

const escapeCode = (char) => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0');
const asciiGlyphs = { '·': '|', '—': '-', '–': '-', '…': '...', '↔': '<->', '─': '-' };
export const terminalText = (line) => String(line).replace(/[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, escapeCode);
export const tone = (style, text) => ({ style, text });

export function terminalOptions(argv) {
  const args = [];
  const options = { color: 'auto', ascii: false };
  let noColor = false;
  for (const arg of argv) {
    if (arg === '--no-color') noColor = true;
    else if (arg === '--ascii') options.ascii = true;
    else if (/^--color=(?:auto|always|never)$/.test(arg)) options.color = arg.slice(8);
    else if (arg === '--color' || arg.startsWith('--color=')) {
      throw new Error('Use --color=auto, --color=always or --color=never.');
    } else args.push(arg);
  }
  if (noColor) options.color = 'never';
  return { args, options };
}

export function colorsEnabled(stream, env, color = 'auto') {
  if (color !== 'auto') return color === 'always';
  return !!stream.isTTY && !env.NO_COLOR && env.TERM !== 'dumb' &&
    (typeof stream.hasColors !== 'function' || stream.hasColors(16, env));
}

// Count common double-width terminal characters without a dependency.
function cellWidth(char) {
  if (/[\p{Mark}\u200d]/u.test(char)) return 0;
  return /[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7af\uf900-\ufaff\ufe10-\ufe6f\uff01-\uff60\uffe0-\uffe6\u{1f300}-\u{1faff}\u{20000}-\u{3fffd}]/u.test(char) ? 2 : 1;
}

const cells = (text) => [...text].reduce((width, char) => width + cellWidth(char), 0);

export function createTerminal(stream, { color = 'auto', ascii = false, env = process.env } = {}) {
  const plain = ascii || env.TERM === 'dumb' || /^(?:C|POSIX)$/i.test(env.LC_ALL || env.LC_CTYPE || env.LANG || '');
  const colored = colorsEnabled(stream, env, color);
  const clean = (value) => {
    const text = terminalText(value);
    return plain ? text.replace(/[^\x20-\x7e]/g, (char) => asciiGlyphs[char] || escapeCode(char)) : text;
  };
  const format = (parts) => parts.map((part) => typeof part === 'object' ? { ...part, text: clean(part.text) } : { text: clean(part) });
  const styled = (parts) => parts.map(({ text, style }) => {
    const code = PALETTE[style];
    return text && code && colored ? '\x1b[' + code + 'm' + text + '\x1b[0m' : text;
  }).join('');
  const columns = () => {
    const width = stream.columns || Number(env.COLUMNS);
    return Number.isInteger(width) && width > 0 ? Math.max(12, width) : Infinity;
  };
  const line = (...parts) => {
    const safe = format(parts);
    const width = columns();
    if (width === Infinity || cells(safe.map(({ text }) => text).join('')) <= width) {
      stream.write(styled(safe) + '\n');
      return;
    }
    let row = [];
    let used = 0;
    let spaces = '';
    const indent = ' '.repeat(Math.min(4, safe[0]?.text.match(/^ */)[0].length || 0));
    const flush = () => {
      stream.write(styled(row) + '\n');
      row = [{ text: indent }];
      used = indent.length;
    };
    for (const { style, text } of safe) {
      for (const word of text.match(/ +|[^ ]+/g) || []) {
        if (word.startsWith(' ')) { spaces += word; continue; }
        if (used + spaces.length + cells(word) > width && used > indent.length) {
          flush();
          spaces = '';
        }
        if (spaces) row.push({ text: spaces });
        used += spaces.length;
        spaces = '';
        let piece = '';
        for (const char of word) {
          const size = cellWidth(char);
          if (used + size > width) {
            row.push({ style, text: piece });
            flush();
            piece = '';
          }
          piece += char;
          used += size;
        }
        row.push({ style, text: piece });
      }
    }
    stream.write(styled(row) + '\n');
  };
  return {
    line,
    prompt: (...parts) => styled(format(parts)),
    heading: (label) => line(tone('brand', label)),
    divider: () => line(tone('muted', '─'.repeat(Math.min(52, columns())))),
  };
}
