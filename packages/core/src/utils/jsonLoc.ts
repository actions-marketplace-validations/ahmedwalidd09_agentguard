/**
 * Pure isomorphic JSON / JSONC parser that preserves exact 1-based line and column
 * locations for every AST node. Browser-compatible with zero runtime dependencies.
 */

export interface SourceLocation {
  readonly line: number;
  readonly column: number;
  readonly endLine: number;
}

export type JsonAstNode =
  | JsonObjectNode
  | JsonArrayNode
  | JsonStringNode
  | JsonNumberNode
  | JsonBooleanNode
  | JsonNullNode;

export interface JsonPropertyNode {
  readonly key: string;
  readonly keyLoc: SourceLocation;
  readonly value: JsonAstNode;
  readonly loc: SourceLocation;
}

export interface JsonObjectNode {
  readonly type: 'object';
  readonly properties: readonly JsonPropertyNode[];
  readonly loc: SourceLocation;
}

export interface JsonArrayNode {
  readonly type: 'array';
  readonly elements: readonly JsonAstNode[];
  readonly loc: SourceLocation;
}

export interface JsonStringNode {
  readonly type: 'string';
  readonly value: string;
  readonly loc: SourceLocation;
}

export interface JsonNumberNode {
  readonly type: 'number';
  readonly value: number;
  readonly loc: SourceLocation;
}

export interface JsonBooleanNode {
  readonly type: 'boolean';
  readonly value: boolean;
  readonly loc: SourceLocation;
}

export interface JsonNullNode {
  readonly type: 'null';
  readonly value: null;
  readonly loc: SourceLocation;
}

export interface JsonParseResult {
  readonly ok: boolean;
  readonly root?: JsonAstNode;
  readonly error?: string;
}

class JsonParser {
  private readonly src: string;
  private readonly len: number;
  private pos = 0;
  private line = 1;
  private col = 1;

  constructor(source: string) {
    // Strip UTF-8 BOM at offset 0 if present
    this.src = source.charCodeAt(0) === 0xfeff ? source.slice(1) : source;
    this.len = this.src.length;
  }

  parse(): JsonParseResult {
    try {
      this.skipWhitespaceAndComments();
      if (this.pos >= this.len) {
        return { ok: false, error: 'Empty JSON document' };
      }
      const root = this.parseValue();
      this.skipWhitespaceAndComments();
      if (this.pos < this.len) {
        return { ok: false, error: `Unexpected trailing content at ${this.line}:${this.col}` };
      }
      return { ok: true, root };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Failed to parse JSON',
      };
    }
  }

  private peek(): string {
    return this.src[this.pos] ?? '';
  }

  private peekNext(): string {
    return this.src[this.pos + 1] ?? '';
  }

  private advance(): string {
    const ch = this.src[this.pos] ?? '';
    this.pos += 1;
    if (ch === '\n') {
      this.line += 1;
      this.col = 1;
    } else if (ch === '\r') {
      if (this.src[this.pos] === '\n') {
        this.pos += 1;
      }
      this.line += 1;
      this.col = 1;
    } else {
      this.col += 1;
    }
    return ch;
  }

  private skipWhitespaceAndComments(): void {
    while (this.pos < this.len) {
      const ch = this.peek();
      if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
        this.advance();
        continue;
      }
      if (ch === '/' && this.peekNext() === '/') {
        this.advance();
        this.advance();
        while (this.pos < this.len && this.peek() !== '\n' && this.peek() !== '\r') {
          this.advance();
        }
        continue;
      }
      if (ch === '/' && this.peekNext() === '*') {
        this.advance();
        this.advance();
        while (this.pos < this.len && !(this.peek() === '*' && this.peekNext() === '/')) {
          this.advance();
        }
        if (this.pos < this.len) {
          this.advance();
          this.advance();
        }
        continue;
      }
      break;
    }
  }

  private parseValue(): JsonAstNode {
    this.skipWhitespaceAndComments();
    const ch = this.peek();
    if (ch === '{') return this.parseObject();
    if (ch === '[') return this.parseArray();
    if (ch === '"') return this.parseString();
    if (ch === 't' || ch === 'f') return this.parseBoolean();
    if (ch === 'n') return this.parseNull();
    if (ch === '-' || (ch >= '0' && ch <= '9')) return this.parseNumber();
    throw new Error(`Unexpected token "${ch}" at ${this.line}:${this.col}`);
  }

  private parseObject(): JsonObjectNode {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // '{'
    const properties: JsonPropertyNode[] = [];
    this.skipWhitespaceAndComments();

    if (this.peek() === '}') {
      const endLine = this.line;
      this.advance();
      return { type: 'object', properties, loc: { line: startLine, column: startCol, endLine } };
    }

    while (this.pos < this.len) {
      this.skipWhitespaceAndComments();
      // Tolerate trailing comma in JSONC
      if (this.peek() === '}') {
        const endLine = this.line;
        this.advance();
        return { type: 'object', properties, loc: { line: startLine, column: startCol, endLine } };
      }

      if (this.peek() !== '"') {
        throw new Error(`Expected string key at ${this.line}:${this.col}`);
      }
      const keyNode = this.parseString();
      this.skipWhitespaceAndComments();
      if (this.peek() !== ':') {
        throw new Error(`Expected ":" after object key at ${this.line}:${this.col}`);
      }
      this.advance();
      const value = this.parseValue();
      properties.push({
        key: keyNode.value,
        keyLoc: keyNode.loc,
        value,
        loc: {
          line: keyNode.loc.line,
          column: keyNode.loc.column,
          endLine: value.loc.endLine,
        },
      });

      this.skipWhitespaceAndComments();
      if (this.peek() === ',') {
        this.advance();
        continue;
      }
      if (this.peek() === '}') {
        const endLine = this.line;
        this.advance();
        return { type: 'object', properties, loc: { line: startLine, column: startCol, endLine } };
      }
      throw new Error(`Expected "," or "}" at ${this.line}:${this.col}`);
    }

    throw new Error(`Unterminated object starting at ${startLine}:${startCol}`);
  }

  private parseArray(): JsonArrayNode {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // '['
    const elements: JsonAstNode[] = [];
    this.skipWhitespaceAndComments();

    if (this.peek() === ']') {
      const endLine = this.line;
      this.advance();
      return { type: 'array', elements, loc: { line: startLine, column: startCol, endLine } };
    }

    while (this.pos < this.len) {
      this.skipWhitespaceAndComments();
      // Tolerate trailing comma in JSONC
      if (this.peek() === ']') {
        const endLine = this.line;
        this.advance();
        return { type: 'array', elements, loc: { line: startLine, column: startCol, endLine } };
      }

      elements.push(this.parseValue());
      this.skipWhitespaceAndComments();

      if (this.peek() === ',') {
        this.advance();
        continue;
      }
      if (this.peek() === ']') {
        const endLine = this.line;
        this.advance();
        return { type: 'array', elements, loc: { line: startLine, column: startCol, endLine } };
      }
      throw new Error(`Expected "," or "]" at ${this.line}:${this.col}`);
    }

    throw new Error(`Unterminated array starting at ${startLine}:${startCol}`);
  }

  private parseString(): JsonStringNode {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // opening '"'
    let out = '';

    while (this.pos < this.len) {
      const ch = this.advance();
      if (ch === '"') {
        return {
          type: 'string',
          value: out,
          loc: { line: startLine, column: startCol, endLine: this.line },
        };
      }
      if (ch === '\\') {
        if (this.pos >= this.len) {
          throw new Error(`Unterminated string escape at ${this.line}:${this.col}`);
        }
        const esc = this.advance();
        switch (esc) {
          case '"':
          case '\\':
          case '/':
            out += esc;
            break;
          case 'b':
            out += '\b';
            break;
          case 'f':
            out += '\f';
            break;
          case 'n':
            out += '\n';
            break;
          case 'r':
            out += '\r';
            break;
          case 't':
            out += '\t';
            break;
          case 'u': {
            const hex = this.src.slice(this.pos, this.pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new Error(`Invalid unicode escape at ${this.line}:${this.col}`);
            }
            for (let i = 0; i < 4; i++) this.advance();
            out += String.fromCharCode(parseInt(hex, 16));
            break;
          }
          default:
            throw new Error(`Invalid escape "\\${esc}" at ${this.line}:${this.col}`);
        }
      } else {
        out += ch;
      }
    }

    throw new Error(`Unterminated string starting at ${startLine}:${startCol}`);
  }

  private parseNumber(): JsonNumberNode {
    const startLine = this.line;
    const startCol = this.col;
    const startPos = this.pos;

    if (this.peek() === '-') this.advance();
    while (this.pos < this.len && this.peek() >= '0' && this.peek() <= '9') {
      this.advance();
    }
    if (this.peek() === '.') {
      this.advance();
      while (this.pos < this.len && this.peek() >= '0' && this.peek() <= '9') {
        this.advance();
      }
    }
    if (this.peek() === 'e' || this.peek() === 'E') {
      this.advance();
      if (this.peek() === '+' || this.peek() === '-') this.advance();
      while (this.pos < this.len && this.peek() >= '0' && this.peek() <= '9') {
        this.advance();
      }
    }

    const raw = this.src.slice(startPos, this.pos);
    const num = Number(raw);
    if (Number.isNaN(num)) {
      throw new Error(`Invalid number "${raw}" at ${startLine}:${startCol}`);
    }
    return {
      type: 'number',
      value: num,
      loc: { line: startLine, column: startCol, endLine: this.line },
    };
  }

  private parseBoolean(): JsonBooleanNode {
    const startLine = this.line;
    const startCol = this.col;
    if (this.src.startsWith('true', this.pos)) {
      for (let i = 0; i < 4; i++) this.advance();
      return {
        type: 'boolean',
        value: true,
        loc: { line: startLine, column: startCol, endLine: this.line },
      };
    }
    if (this.src.startsWith('false', this.pos)) {
      for (let i = 0; i < 5; i++) this.advance();
      return {
        type: 'boolean',
        value: false,
        loc: { line: startLine, column: startCol, endLine: this.line },
      };
    }
    throw new Error(`Invalid literal at ${startLine}:${startCol}`);
  }

  private parseNull(): JsonNullNode {
    const startLine = this.line;
    const startCol = this.col;
    if (this.src.startsWith('null', this.pos)) {
      for (let i = 0; i < 4; i++) this.advance();
      return {
        type: 'null',
        value: null,
        loc: { line: startLine, column: startCol, endLine: this.line },
      };
    }
    throw new Error(`Invalid literal at ${startLine}:${startCol}`);
  }
}

export function parseJsonWithLocations(source: string): JsonParseResult {
  return new JsonParser(source).parse();
}

export function getObjectProperty(
  node: JsonObjectNode,
  key: string,
): JsonPropertyNode | undefined {
  return node.properties.find((prop) => prop.key === key);
}
