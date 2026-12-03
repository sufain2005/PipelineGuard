export interface ReportValidationOptions {
  maxBytes?: number;
  maxDepth?: number;
  maxArrayLength?: number;
}

const DEFAULT_MAX_BYTES = 5 * 1024 * 1024; // 5 MiB
const DEFAULT_MAX_DEPTH = 32;
const DEFAULT_MAX_ARRAY = 25000;

export class ReportValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReportValidationError';
  }
}

export function validateJsonReportStructure(
  rawInput: string | Buffer,
  options: ReportValidationOptions = {},
): unknown {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxArray = options.maxArrayLength ?? DEFAULT_MAX_ARRAY;

  const byteLen = typeof rawInput === 'string' ? Buffer.byteLength(rawInput, 'utf8') : rawInput.byteLength;
  if (byteLen === 0) {
    throw new ReportValidationError('Report payload is empty.');
  }
  if (byteLen > maxBytes) {
    throw new ReportValidationError(`Report payload exceeds maximum allowed size (${maxBytes} bytes).`);
  }

  let parsed: unknown;
  try {
    const text = typeof rawInput === 'string' ? rawInput : rawInput.toString('utf8');
    parsed = JSON.parse(text);
  } catch {
    throw new ReportValidationError('Report payload is not valid JSON.');
  }

  if (parsed === null || typeof parsed !== 'object') {
    throw new ReportValidationError('Report root must be a JSON object or array.');
  }

  // Iterative depth & size walk to avoid stack overflow on adversarial nesting
  const stack: Array<{ value: unknown; depth: number }> = [{ value: parsed, depth: 1 }];
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (current.depth > maxDepth) {
      throw new ReportValidationError(`Report JSON exceeds maximum nesting depth (${maxDepth}).`);
    }
    const val = current.value;
    if (Array.isArray(val)) {
      if (val.length > maxArray) {
        throw new ReportValidationError(`Report array exceeds maximum length (${maxArray}).`);
      }
      for (let i = 0; i < val.length; i++) {
        const item = val[i];
        if (item && typeof item === 'object') {
          stack.push({ value: item, depth: current.depth + 1 });
        }
      }
    } else if (val && typeof val === 'object') {
      for (const child of Object.values(val as Record<string, unknown>)) {
        if (child && typeof child === 'object') {
          stack.push({ value: child, depth: current.depth + 1 });
        }
      }
    }
  }

  return parsed;
}
