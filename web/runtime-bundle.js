// Deterministic classic-script bundler for Wormhole's v2 browser runtime.
// Links the ESM runtime modules into a single zero-dependency classic IIFE
// without duplicating code between ESM and synchronous <script> / Worker execution.

export const RUNTIME_MODULE_ORDER = Object.freeze([
  "rewriter-wasm.js",
  "url.js",
  "rewriter.js",
  "js-rewriter.js",
  "js-runtime.js",
]);

function normalizeModuleId(specifier) {
  let s = String(specifier || "").trim();
  while (s.startsWith("./")) {
    s = s.slice(2);
  }
  return s;
}

function getModuleSource(moduleSources, id) {
  if (!moduleSources) return null;
  if (moduleSources instanceof Map) {
    return (
      moduleSources.get(id) ??
      moduleSources.get("./" + id) ??
      null
    );
  }
  if (typeof moduleSources === "object") {
    return (
      moduleSources[id] ??
      moduleSources["./" + id] ??
      null
    );
  }
  return null;
}

const REGEX_PREV_KEYWORDS = new Set([
  "return",
  "throw",
  "case",
  "delete",
  "void",
  "typeof",
  "yield",
  "await",
  "in",
  "instanceof",
  "new",
  "else",
  "do",
  "of",
]);

function isIdentStart(ch) {
  return (
    (ch >= "a" && ch <= "z") ||
    (ch >= "A" && ch <= "Z") ||
    ch === "_" ||
    ch === "$"
  );
}

function isIdentPart(ch) {
  return (
    isIdentStart(ch) ||
    (ch >= "0" && ch <= "9")
  );
}

function isRegexAllowedAfter(prevToken) {
  if (!prevToken) return true;
  if (prevToken.type === "ident") {
    return REGEX_PREV_KEYWORDS.has(prevToken.value);
  }
  if (prevToken.type === "punct") {
    const v = prevToken.value;
    if (v === ")" || v === "]" || v === "}" || v === "++" || v === "--") {
      return false;
    }
    return true;
  }
  return false;
}

function skipLineComment(src, i) {
  let p = i + 2;
  while (p < src.length && src[p] !== "\n" && src[p] !== "\r") {
    p += 1;
  }
  return p;
}

function skipBlockComment(src, i) {
  const end = src.indexOf("*/", i + 2);
  return end === -1 ? src.length : end + 2;
}

function skipQuotedString(src, i) {
  const quote = src[i];
  let p = i + 1;
  while (p < src.length) {
    const ch = src[p];
    if (ch === "\\") {
      p += 2;
      continue;
    }
    if (ch === quote) {
      return p + 1;
    }
    p += 1;
  }
  return src.length;
}

function skipRegexLiteral(src, i) {
  let p = i + 1;
  let inClass = false;
  while (p < src.length) {
    const ch = src[p];
    if (ch === "\\") {
      p += 2;
      continue;
    }
    if (ch === "[") {
      inClass = true;
      p += 1;
      continue;
    }
    if (ch === "]" && inClass) {
      inClass = false;
      p += 1;
      continue;
    }
    if (ch === "/" && !inClass) {
      p += 1;
      while (p < src.length && isIdentPart(src[p])) p += 1;
      return p;
    }
    if (ch === "\n" || ch === "\r") {
      return p;
    }
    p += 1;
  }
  return src.length;
}

function skipTemplateLiteral(src, i) {
  let p = i + 1;
  while (p < src.length) {
    const ch = src[p];
    if (ch === "\\") {
      p += 2;
      continue;
    }
    if (ch === "`") {
      return p + 1;
    }
    if (ch === "$" && src[p + 1] === "{") {
      p += 2;
      p = skipTemplateExpression(src, p);
      continue;
    }
    p += 1;
  }
  return src.length;
}

function skipTemplateExpression(src, start) {
  let p = start;
  let depth = 1;
  let prevToken = { type: "punct", value: "{" };
  while (p < src.length && depth > 0) {
    const ch = src[p];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v") {
      p += 1;
      continue;
    }
    if (ch === "/" && src[p + 1] === "/") {
      p = skipLineComment(src, p);
      continue;
    }
    if (ch === "/" && src[p + 1] === "*") {
      p = skipBlockComment(src, p);
      continue;
    }
    if (ch === "'" || ch === '"') {
      p = skipQuotedString(src, p);
      prevToken = { type: "literal", value: "str" };
      continue;
    }
    if (ch === "`") {
      p = skipTemplateLiteral(src, p);
      prevToken = { type: "literal", value: "tpl" };
      continue;
    }
    if (ch === "/" && isRegexAllowedAfter(prevToken)) {
      p = skipRegexLiteral(src, p);
      prevToken = { type: "literal", value: "re" };
      continue;
    }
    if (ch === "{") {
      depth += 1;
      p += 1;
      prevToken = { type: "punct", value: "{" };
      continue;
    }
    if (ch === "}") {
      depth -= 1;
      p += 1;
      prevToken = { type: "punct", value: "}" };
      continue;
    }
    if (isIdentStart(ch)) {
      let end = p + 1;
      while (end < src.length && isIdentPart(src[end])) end += 1;
      prevToken = { type: "ident", value: src.slice(p, end) };
      p = end;
      continue;
    }
    if (ch >= "0" && ch <= "9") {
      let end = p + 1;
      while (end < src.length && (isIdentPart(src[end]) || src[end] === ".")) end += 1;
      prevToken = { type: "literal", value: "num" };
      p = end;
      continue;
    }
    const two = src.slice(p, p + 2);
    if (two === "++" || two === "--") {
      prevToken = { type: "punct", value: two };
      p += 2;
      continue;
    }
    prevToken = { type: "punct", value: ch };
    p += 1;
  }
  return p;
}

function skipWsAndComments(src, i) {
  let p = i;
  while (p < src.length) {
    const ch = src[p];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v") {
      p += 1;
      continue;
    }
    if (ch === "/" && src[p + 1] === "/") {
      p = skipLineComment(src, p);
      continue;
    }
    if (ch === "/" && src[p + 1] === "*") {
      p = skipBlockComment(src, p);
      continue;
    }
    break;
  }
  return p;
}

function decodeQuotedLiteral(raw) {
  const quote = raw[0];
  let out = "";
  for (let i = 1; i < raw.length - 1; i += 1) {
    if (raw[i] === "\\" && i + 1 < raw.length - 1) {
      const next = raw[i + 1];
      if (next === "n") out += "\n";
      else if (next === "r") out += "\r";
      else if (next === "t") out += "\t";
      else out += next;
      i += 1;
    } else if (raw[i] !== quote) {
      out += raw[i];
    }
  }
  return out;
}

function readStatementEnd(src, start) {
  let p = start;
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let prevToken = null;
  let sawNewlineAtTop = false;

  while (p < src.length) {
    const ch = src[p];
    if (ch === "\n" || ch === "\r") {
      if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
        sawNewlineAtTop = true;
      }
      p += 1;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\f" || ch === "\v") {
      p += 1;
      continue;
    }
    if (ch === "/" && src[p + 1] === "/") {
      p = skipLineComment(src, p);
      continue;
    }
    if (ch === "/" && src[p + 1] === "*") {
      const next = skipBlockComment(src, p);
      if (
        braceDepth === 0 &&
        parenDepth === 0 &&
        bracketDepth === 0 &&
        (src.slice(p, next).includes("\n") || src.slice(p, next).includes("\r"))
      ) {
        sawNewlineAtTop = true;
      }
      p = next;
      continue;
    }
    if (ch === "'" || ch === '"') {
      p = skipQuotedString(src, p);
      prevToken = { type: "literal", value: "str" };
      continue;
    }
    if (ch === "`") {
      p = skipTemplateLiteral(src, p);
      prevToken = { type: "literal", value: "tpl" };
      continue;
    }
    if (ch === "/" && isRegexAllowedAfter(prevToken)) {
      p = skipRegexLiteral(src, p);
      prevToken = { type: "literal", value: "re" };
      continue;
    }

    if (ch === ";" && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
      return p + 1;
    }

    if (
      sawNewlineAtTop &&
      braceDepth === 0 &&
      parenDepth === 0 &&
      bracketDepth === 0 &&
      prevToken &&
      (prevToken.type === "literal" ||
        prevToken.value === "}" ||
        prevToken.value === ")" ||
        prevToken.value === "]" ||
        (prevToken.type === "ident" && prevToken.value !== "from"))
    ) {
      // Allow multiline `import { ... }\n from "./mod.js"` and `export { ... }\n from "./mod.js"`.
      const ahead = skipWsAndComments(src, p);
      if (
        src.slice(ahead, ahead + 4) === "from" &&
        !isIdentPart(src[ahead + 4] || "")
      ) {
        sawNewlineAtTop = false;
      } else if (ch !== "{" && ch !== "(" && ch !== "[" && ch !== "from") {
        return p;
      }
    }

    if (ch === "{") {
      braceDepth += 1;
      p += 1;
      prevToken = { type: "punct", value: "{" };
      continue;
    }
    if (ch === "}") {
      if (braceDepth > 0) braceDepth -= 1;
      p += 1;
      prevToken = { type: "punct", value: "}" };
      if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
        sawNewlineAtTop = false;
      }
      continue;
    }
    if (ch === "(") {
      parenDepth += 1;
      p += 1;
      prevToken = { type: "punct", value: "(" };
      continue;
    }
    if (ch === ")") {
      if (parenDepth > 0) parenDepth -= 1;
      p += 1;
      prevToken = { type: "punct", value: ")" };
      continue;
    }
    if (ch === "[") {
      bracketDepth += 1;
      p += 1;
      prevToken = { type: "punct", value: "[" };
      continue;
    }
    if (ch === "]") {
      if (bracketDepth > 0) bracketDepth -= 1;
      p += 1;
      prevToken = { type: "punct", value: "]" };
      continue;
    }

    if (isIdentStart(ch)) {
      let end = p + 1;
      while (end < src.length && isIdentPart(src[end])) end += 1;
      prevToken = { type: "ident", value: src.slice(p, end) };
      p = end;
      continue;
    }
    if (ch >= "0" && ch <= "9") {
      let end = p + 1;
      while (end < src.length && (isIdentPart(src[end]) || src[end] === ".")) end += 1;
      prevToken = { type: "literal", value: "num" };
      p = end;
      continue;
    }
    prevToken = { type: "punct", value: ch };
    p += 1;
  }
  return src.length;
}

function parseNamedSpecifiers(clause) {
  const inner = clause.trim().replace(/^\{/, "").replace(/\}$/, "").trim();
  if (!inner) return [];
  const items = [];
  for (const part of inner.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const asMatch = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(trimmed);
    if (asMatch) {
      items.push({ imported: asMatch[1], local: asMatch[2] });
    } else if (/^[A-Za-z_$][\w$]*$/.test(trimmed)) {
      items.push({ imported: trimmed, local: trimmed });
    }
  }
  return items;
}

function stripTrailingAssertions(clause) {
  // Strip trailing `with { ... }` or `assert { ... }` import attributes after specifier string.
  let p = 0;
  while (p < clause.length) {
    const ch = clause[p];
    if (ch === "'" || ch === '"') {
      const end = skipQuotedString(clause, p);
      return {
        specifier: decodeQuotedLiteral(clause.slice(p, end)),
        rest: clause.slice(end).trim(),
      };
    }
    p += 1;
  }
  return null;
}

function extractBindingNamesFromPattern(pattern) {
  const names = [];
  let p = 0;
  let depth = 0;
  let inBrace = false;

  // Walk destructuring pattern cleanly.
  function scan(str) {
    const out = [];
    let i = 0;
    while (i < str.length) {
      const ch = str[i];
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === ",") {
        i += 1;
        continue;
      }
      if (ch === "'" || ch === '"') {
        i = skipQuotedString(str, i);
        continue;
      }
      if (ch === "`") {
        i = skipTemplateLiteral(str, i);
        continue;
      }
      if (ch === "=") {
        // Skip default value expression until top-level `,` or end of pattern.
        i += 1;
        let dParen = 0;
        let dBrace = 0;
        let dBrack = 0;
        while (i < str.length) {
          const c = str[i];
          if (c === "'" || c === '"') {
            i = skipQuotedString(str, i);
            continue;
          }
          if (c === "`") {
            i = skipTemplateLiteral(str, i);
            continue;
          }
          if (c === "(") dParen += 1;
          else if (c === ")" && dParen > 0) dParen -= 1;
          else if (c === "{") dBrace += 1;
          else if (c === "}" && dBrace > 0) dBrace -= 1;
          else if (c === "[") dBrack += 1;
          else if (c === "]" && dBrack > 0) dBrack -= 1;
          else if (c === "," && dParen === 0 && dBrace === 0 && dBrack === 0) break;
          i += 1;
        }
        continue;
      }
      if (ch === "{") {
        // Object destructuring: find matching `}` and parse `key: binding` or shorthand `ident`.
        let d = 1;
        let end = i + 1;
        while (end < str.length && d > 0) {
          if (str[end] === "'" || str[end] === '"') {
            end = skipQuotedString(str, end);
            continue;
          }
          if (str[end] === "{") d += 1;
          else if (str[end] === "}") d -= 1;
          end += 1;
        }
        const body = str.slice(i + 1, end - 1);
        // Split top-level commas inside object pattern.
        let partStart = 0;
        let dp = 0;
        let db = 0;
        let dk = 0;
        for (let k = 0; k <= body.length; k += 1) {
          const c = k < body.length ? body[k] : ",";
          if (k < body.length && (c === "'" || c === '"')) {
            k = skipQuotedString(body, k) - 1;
            continue;
          }
          if (c === "(") dp += 1;
          else if (c === ")" && dp > 0) dp -= 1;
          else if (c === "{") db += 1;
          else if (c === "}" && db > 0) db -= 1;
          else if (c === "[") dk += 1;
          else if (c === "]" && dk > 0) dk -= 1;
          else if (c === "," && dp === 0 && db === 0 && dk === 0) {
            const item = body.slice(partStart, k).trim();
            partStart = k + 1;
            if (!item) continue;
            if (item.startsWith("...")) {
              out.push(...scan(item.slice(3)));
              continue;
            }
            // Find `:` before `=` at depth 0.
            let colonIdx = -1;
            let pd = 0;
            let bd = 0;
            let kd = 0;
            for (let m = 0; m < item.length; m += 1) {
              const mc = item[m];
              if (mc === "'" || mc === '"') {
                m = skipQuotedString(item, m) - 1;
                continue;
              }
              if (mc === "(") pd += 1;
              else if (mc === ")" && pd > 0) pd -= 1;
              else if (mc === "{") bd += 1;
              else if (mc === "}" && bd > 0) bd -= 1;
              else if (mc === "[") kd += 1;
              else if (mc === "]" && kd > 0) kd -= 1;
              else if (pd === 0 && bd === 0 && kd === 0) {
                if (mc === ":") {
                  colonIdx = m;
                  break;
                }
                if (mc === "=") break;
              }
            }
            if (colonIdx !== -1) {
              out.push(...scan(item.slice(colonIdx + 1)));
            } else {
              const eqIdx = item.indexOf("=");
              const ident = (eqIdx === -1 ? item : item.slice(0, eqIdx)).trim();
              if (/^[A-Za-z_$][\w$]*$/.test(ident)) out.push(ident);
            }
          }
        }
        i = end;
        continue;
      }
      if (ch === "[") {
        let d = 1;
        let end = i + 1;
        while (end < str.length && d > 0) {
          if (str[end] === "'" || str[end] === '"') {
            end = skipQuotedString(str, end);
            continue;
          }
          if (str[end] === "[") d += 1;
          else if (str[end] === "]") d -= 1;
          end += 1;
        }
        out.push(...scan(str.slice(i + 1, end - 1)));
        i = end;
        continue;
      }
      if (str.slice(i, i + 3) === "...") {
        i += 3;
        continue;
      }
      if (isIdentStart(ch)) {
        let end = i + 1;
        while (end < str.length && isIdentPart(str[end])) end += 1;
        out.push(str.slice(i, end));
        i = end;
        continue;
      }
      i += 1;
    }
    return out;
  }

  void p;
  void depth;
  void inBrace;
  void names;
  return scan(pattern);
}

function extractVarDeclarationNames(declWithoutExport) {
  // e.g. `const a = 1, { b, c: d } = obj;`
  const m = /^(?:const|let|var)\b([\s\S]*)$/.exec(declWithoutExport.trim());
  if (!m) return [];
  const rest = m[1].trim().replace(/;$/, "");
  const names = [];
  let i = 0;
  let patternStart = 0;
  let dParen = 0;
  let dBrace = 0;
  let dBrack = 0;
  let inInit = false;

  while (i <= rest.length) {
    const ch = i < rest.length ? rest[i] : ",";
    if (i < rest.length) {
      if (ch === "'" || ch === '"') {
        i = skipQuotedString(rest, i);
        continue;
      }
      if (ch === "`") {
        i = skipTemplateLiteral(rest, i);
        continue;
      }
      if (ch === "/" && rest[i + 1] === "/") {
        i = skipLineComment(rest, i);
        continue;
      }
      if (ch === "/" && rest[i + 1] === "*") {
        i = skipBlockComment(rest, i);
        continue;
      }
      if (ch === "(") dParen += 1;
      else if (ch === ")" && dParen > 0) dParen -= 1;
      else if (ch === "{") dBrace += 1;
      else if (ch === "}" && dBrace > 0) dBrace -= 1;
      else if (ch === "[") dBrack += 1;
      else if (ch === "]" && dBrack > 0) dBrack -= 1;
      else if (ch === "=" && dParen === 0 && dBrace === 0 && dBrack === 0 && !inInit) {
        const pattern = rest.slice(patternStart, i).trim();
        names.push(...extractBindingNamesFromPattern(pattern));
        inInit = true;
      }
    }
    if (ch === "," && dParen === 0 && dBrace === 0 && dBrack === 0) {
      if (!inInit) {
        const pattern = rest.slice(patternStart, i).trim();
        names.push(...extractBindingNamesFromPattern(pattern));
      }
      inInit = false;
      patternStart = i + 1;
    }
    i += 1;
  }
  return names;
}

function transformImportStatement(stmt, tempCounter) {
  const trimmed = stmt.trim().replace(/;$/, "").trim();
  const body = trimmed.slice("import".length).trim();

  // Side-effect import: import "spec"
  if (body.startsWith("'") || body.startsWith('"')) {
    const parsed = stripTrailingAssertions(body);
    if (!parsed) return "";
    return `__require(${JSON.stringify(parsed.specifier)});`;
  }

  // Find `from` keyword outside `{ ... }`
  let p = 0;
  let braceDepth = 0;
  let fromIdx = -1;
  while (p < body.length) {
    const ch = body[p];
    if (ch === "{") braceDepth += 1;
    else if (ch === "}" && braceDepth > 0) braceDepth -= 1;
    else if (
      braceDepth === 0 &&
      body.slice(p, p + 4) === "from" &&
      (p === 0 || !isIdentPart(body[p - 1])) &&
      !isIdentPart(body[p + 4] || "")
    ) {
      fromIdx = p;
      break;
    }
    p += 1;
  }
  if (fromIdx === -1) return "";

  const clause = body.slice(0, fromIdx).trim();
  const afterFrom = body.slice(fromIdx + 4).trim();
  const parsedSpec = stripTrailingAssertions(afterFrom);
  if (!parsedSpec) return "";
  const reqCall = `__require(${JSON.stringify(parsedSpec.specifier)})`;

  // Namespace import: * as ns
  const nsOnly = /^\*\s+as\s+([A-Za-z_$][\w$]*)$/.exec(clause);
  if (nsOnly) {
    return `const ${nsOnly[1]} = ${reqCall};`;
  }

  // Named only: { a, b as c }
  if (clause.startsWith("{")) {
    const specs = parseNamedSpecifiers(clause);
    if (specs.length === 0) return `${reqCall};`;
    const destruct = specs
      .map((s) => (s.imported === s.local ? s.local : `${s.imported}: ${s.local}`))
      .join(", ");
    return `const { ${destruct} } = ${reqCall};`;
  }

  // Default + optional `, { ... }` or `, * as ns`
  const commaIdx = clause.indexOf(",");
  if (commaIdx === -1) {
    return `const ${clause} = ${reqCall}.default;`;
  }

  const defName = clause.slice(0, commaIdx).trim();
  const restClause = clause.slice(commaIdx + 1).trim();
  const tmpVar = `__wh_imp_${tempCounter.next++}`;
  const lines = [`const ${tmpVar} = ${reqCall};`, `const ${defName} = ${tmpVar}.default;`];
  const restNs = /^\*\s+as\s+([A-Za-z_$][\w$]*)$/.exec(restClause);
  if (restNs) {
    lines.push(`const ${restNs[1]} = ${tmpVar};`);
  } else if (restClause.startsWith("{")) {
    const specs = parseNamedSpecifiers(restClause);
    if (specs.length > 0) {
      const destruct = specs
        .map((s) => (s.imported === s.local ? s.local : `${s.imported}: ${s.local}`))
        .join(", ");
      lines.push(`const { ${destruct} } = ${tmpVar};`);
    }
  }
  return lines.join(" ");
}

function transformModuleSource(source, moduleId) {
  let src = String(source ?? "");
  if (src.startsWith("#!")) {
    const nl = src.indexOf("\n");
    src = nl === -1 ? "" : src.slice(nl + 1);
  }

  const exportsList = [];
  const tempCounter = { next: 1 };
  let out = "";
  let pos = 0;
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let prevToken = null;
  let sawNewlineSinceToken = false;

  while (pos < src.length) {
    const ch = src[pos];

    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v") {
      if (ch === "\n" || ch === "\r") sawNewlineSinceToken = true;
      out += ch;
      pos += 1;
      continue;
    }
    if (ch === "/" && src[pos + 1] === "/") {
      const end = skipLineComment(src, pos);
      out += src.slice(pos, end);
      pos = end;
      continue;
    }
    if (ch === "/" && src[pos + 1] === "*") {
      const end = skipBlockComment(src, pos);
      const commentText = src.slice(pos, end);
      if (commentText.includes("\n") || commentText.includes("\r")) {
        sawNewlineSinceToken = true;
      }
      out += commentText;
      pos = end;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const end = skipQuotedString(src, pos);
      out += src.slice(pos, end);
      pos = end;
      prevToken = { type: "literal", value: "str" };
      sawNewlineSinceToken = false;
      continue;
    }
    if (ch === "`") {
      const end = skipTemplateLiteral(src, pos);
      out += src.slice(pos, end);
      pos = end;
      prevToken = { type: "literal", value: "tpl" };
      sawNewlineSinceToken = false;
      continue;
    }
    if (ch === "/" && isRegexAllowedAfter(prevToken)) {
      const end = skipRegexLiteral(src, pos);
      out += src.slice(pos, end);
      pos = end;
      prevToken = { type: "literal", value: "re" };
      sawNewlineSinceToken = false;
      continue;
    }

    const atTopLevel =
      braceDepth === 0 &&
      parenDepth === 0 &&
      bracketDepth === 0 &&
      (!prevToken ||
        prevToken.value === ";" ||
        prevToken.value === "}" ||
        prevToken.type === "stmtEnd" ||
        (sawNewlineSinceToken && prevToken.value !== "."));

    if (
      atTopLevel &&
      src.slice(pos, pos + 6) === "import" &&
      !isIdentPart(src[pos + 6] || "")
    ) {
      const afterKw = skipWsAndComments(src, pos + 6);
      const nextCh = src[afterKw] || "";
      if (nextCh !== "(" && nextCh !== ".") {
        const stmtEnd = readStatementEnd(src, pos);
        const stmt = src.slice(pos, stmtEnd);
        out += transformImportStatement(stmt, tempCounter);
        pos = stmtEnd;
        prevToken = { type: "stmtEnd", value: ";" };
        sawNewlineSinceToken = false;
        continue;
      }
    }

    if (
      atTopLevel &&
      src.slice(pos, pos + 6) === "export" &&
      !isIdentPart(src[pos + 6] || "")
    ) {
      const afterExport = skipWsAndComments(src, pos + 6);

      // export default ...
      if (
        src.slice(afterExport, afterExport + 7) === "default" &&
        !isIdentPart(src[afterExport + 7] || "")
      ) {
        const afterDefault = skipWsAndComments(src, afterExport + 7);
        const fnMatch = /^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/.exec(
          src.slice(afterDefault, afterDefault + 128),
        );
        const clsMatch = /^class\s+([A-Za-z_$][\w$]*)/.exec(
          src.slice(afterDefault, afterDefault + 128),
        );
        if (fnMatch) {
          out += src.slice(afterDefault, afterDefault + fnMatch[0].length);
          exportsList.push({ local: fnMatch[1], exported: "default" });
          pos = afterDefault + fnMatch[0].length;
          prevToken = { type: "ident", value: fnMatch[1] };
          sawNewlineSinceToken = false;
          continue;
        }
        if (clsMatch) {
          out += src.slice(afterDefault, afterDefault + clsMatch[0].length);
          exportsList.push({ local: clsMatch[1], exported: "default" });
          pos = afterDefault + clsMatch[0].length;
          prevToken = { type: "ident", value: clsMatch[1] };
          sawNewlineSinceToken = false;
          continue;
        }
        const defVar = `__wh_default_${tempCounter.next++}`;
        out += `const ${defVar} = `;
        exportsList.push({ local: defVar, exported: "default" });
        pos = afterDefault;
        prevToken = { type: "punct", value: "=" };
        sawNewlineSinceToken = false;
        continue;
      }

      // export * from "..." or export * as ns from "..."
      if (src[afterExport] === "*") {
        const stmtEnd = readStatementEnd(src, pos);
        const stmt = src.slice(pos, stmtEnd).trim().replace(/;$/, "");
        const nsReexp = /^export\s*\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+([\s\S]+)$/.exec(stmt);
        const starReexp = /^export\s*\*\s+from\s+([\s\S]+)$/.exec(stmt);
        if (nsReexp) {
          const parsedSpec = stripTrailingAssertions(nsReexp[2].trim());
          if (parsedSpec) {
            out += `__exports.${nsReexp[1]} = __require(${JSON.stringify(parsedSpec.specifier)});`;
          }
        } else if (starReexp) {
          const parsedSpec = stripTrailingAssertions(starReexp[1].trim());
          if (parsedSpec) {
            out += `Object.assign(__exports, __require(${JSON.stringify(parsedSpec.specifier)}));`;
          }
        }
        pos = stmtEnd;
        prevToken = { type: "stmtEnd", value: ";" };
        sawNewlineSinceToken = false;
        continue;
      }

      // export { ... } or export { ... } from "..."
      if (src[afterExport] === "{") {
        const stmtEnd = readStatementEnd(src, pos);
        const stmt = src.slice(pos, stmtEnd).trim().replace(/;$/, "");
        const closeBrace = stmt.indexOf("}");
        const braceClause = stmt.slice(stmt.indexOf("{"), closeBrace + 1);
        const afterClause = stmt.slice(closeBrace + 1).trim();
        const specs = parseNamedSpecifiers(braceClause);
        if (afterClause.startsWith("from")) {
          const parsedSpec = stripTrailingAssertions(afterClause.slice(4).trim());
          if (parsedSpec) {
            const tmp = `__wh_reexp_${tempCounter.next++}`;
            let snippet = `const ${tmp} = __require(${JSON.stringify(parsedSpec.specifier)});`;
            for (const s of specs) {
              snippet += ` __exports.${s.local} = ${tmp}.${s.imported};`;
            }
            out += snippet;
          }
        } else {
          for (const s of specs) {
            exportsList.push({ local: s.imported, exported: s.local });
          }
        }
        pos = stmtEnd;
        prevToken = { type: "stmtEnd", value: ";" };
        sawNewlineSinceToken = false;
        continue;
      }

      // export async function name / export function name / export class Name / export const|let|var
      const restSlice = src.slice(afterExport, afterExport + 160);
      const declMatch = /^(async\s+function(?:\s*\*|\s+)|function(?:\s*\*|\s+)|class\s+)([A-Za-z_$][\w$]*)/.exec(
        restSlice,
      );
      if (declMatch) {
        out += src.slice(afterExport, afterExport + declMatch[0].length);
        exportsList.push({ local: declMatch[2], exported: declMatch[2] });
        pos = afterExport + declMatch[0].length;
        prevToken = { type: "ident", value: declMatch[2] };
        sawNewlineSinceToken = false;
        continue;
      }

      const varMatch = /^(const|let|var)\b/.exec(restSlice);
      if (varMatch) {
        const stmtEnd = readStatementEnd(src, pos);
        const declCode = src.slice(afterExport, stmtEnd);
        const names = extractVarDeclarationNames(declCode);
        for (const name of names) {
          exportsList.push({ local: name, exported: name });
        }
        out += declCode;
        pos = stmtEnd;
        prevToken = { type: "stmtEnd", value: ";" };
        sawNewlineSinceToken = false;
        continue;
      }
    }

    if (ch === "{") {
      braceDepth += 1;
      out += ch;
      pos += 1;
      prevToken = { type: "punct", value: "{" };
      sawNewlineSinceToken = false;
      continue;
    }
    if (ch === "}") {
      if (braceDepth > 0) braceDepth -= 1;
      out += ch;
      pos += 1;
      prevToken = { type: "punct", value: "}" };
      sawNewlineSinceToken = false;
      continue;
    }
    if (ch === "(") {
      parenDepth += 1;
      out += ch;
      pos += 1;
      prevToken = { type: "punct", value: "(" };
      sawNewlineSinceToken = false;
      continue;
    }
    if (ch === ")") {
      if (parenDepth > 0) parenDepth -= 1;
      out += ch;
      pos += 1;
      prevToken = { type: "punct", value: ")" };
      sawNewlineSinceToken = false;
      continue;
    }
    if (ch === "[") {
      bracketDepth += 1;
      out += ch;
      pos += 1;
      prevToken = { type: "punct", value: "[" };
      sawNewlineSinceToken = false;
      continue;
    }
    if (ch === "]") {
      if (bracketDepth > 0) bracketDepth -= 1;
      out += ch;
      pos += 1;
      prevToken = { type: "punct", value: "]" };
      sawNewlineSinceToken = false;
      continue;
    }

    if (isIdentStart(ch)) {
      let end = pos + 1;
      while (end < src.length && isIdentPart(src[end])) end += 1;
      const ident = src.slice(pos, end);
      if (ident === "import" && src.slice(end, end + 5) === ".meta" && src.slice(end + 5, end + 9) === ".url") {
        out += "__wh_import_meta_url";
        pos = end + 9;
        prevToken = { type: "ident", value: "__wh_import_meta_url" };
        sawNewlineSinceToken = false;
        continue;
      }
      out += ident;
      pos = end;
      prevToken = { type: "ident", value: ident };
      sawNewlineSinceToken = false;
      continue;
    }

    if (ch >= "0" && ch <= "9") {
      let end = pos + 1;
      while (end < src.length && (isIdentPart(src[end]) || src[end] === ".")) end += 1;
      out += src.slice(pos, end);
      pos = end;
      prevToken = { type: "literal", value: "num" };
      sawNewlineSinceToken = false;
      continue;
    }

    const two = src.slice(pos, pos + 2);
    if (two === "++" || two === "--") {
      out += two;
      pos += 2;
      prevToken = { type: "punct", value: two };
      sawNewlineSinceToken = false;
      continue;
    }

    out += ch;
    pos += 1;
    prevToken = { type: "punct", value: ch };
    sawNewlineSinceToken = false;
  }

  const exportBindings = exportsList
    .map((e) => `  __exports[${JSON.stringify(e.exported)}] = ${e.local};`)
    .join("\n");

  return [
    `  __wh_bundle_modules__[${JSON.stringify(moduleId)}] = (function () {`,
    `    const __exports = Object.create(null);`,
    out,
    exportBindings,
    `    return __exports;`,
    `  })();`,
  ].join("\n");
}

export function buildClassicRuntimeBundle(moduleSources, options = {}) {
  const autoInstall = options.autoInstall !== false;
  const factoryBlocks = [];

  for (const rawId of RUNTIME_MODULE_ORDER) {
    const id = normalizeModuleId(rawId);
    const src = getModuleSource(moduleSources, id);
    if (typeof src !== "string" || !src.trim()) {
      throw new Error(`Missing required Wormhole runtime module source: ${id}`);
    }
    factoryBlocks.push(transformModuleSource(src, id));
  }

  const installSnippet = autoInstall
    ? [
        `  const __runtimeMod = __wh_bundle_modules__["js-runtime.js"];`,
        `  if (`,
        `    __runtimeMod &&`,
        `    typeof __runtimeMod.installWormholeRuntime === "function" &&`,
        `    __global &&`,
        `    __global.__wormholeConfig`,
        `  ) {`,
        `    __runtimeMod.installWormholeRuntime(__global, __global.__wormholeConfig);`,
        `  }`,
      ].join("\n")
    : "";

  return [
    `(function (__global) {`,
    `  "use strict";`,
    `  const __wh_cfg__ = __global && __global.__wormholeConfig;`,
    `  const __wh_import_meta_url = (__wh_cfg__ && typeof __wh_cfg__.proxyBase === "string" && __wh_cfg__.proxyBase)`,
    `    ? String(__wh_cfg__.proxyBase).replace(/\\/+$/, "") + "/rewriter-wasm.js"`,
    `    : "file:///wormhole/rewriter-wasm.js";`,
    `  const __wh_bundle_modules__ = Object.create(null);`,
    `  const __wh_wasm_stub__ = Object.freeze({`,
    `    markBuiltinJsRewriter: function (fn) { return fn; },`,
    `    markBuiltinImportMapRewriter: function (fn) { return fn; },`,
    `    isBuiltinJsRewriter: function () { return false; },`,
    `    isBuiltinImportMapRewriter: function () { return false; },`,
    `    isRewriterWasmReady: function () { return false; },`,
    `    initRewriterWasm: function () { return Promise.resolve(null); },`,
    `    wasmEncodeTargetUrl: function () { return null; },`,
    `    wasmDecodeTargetUrl: function () { return undefined; },`,
    `    wasmResolveReference: function () { return undefined; },`,
    `    wasmRewriteUrl: function () { return null; },`,
    `    wasmRewriteCss: function () { return null; },`,
    `    wasmRewriteJs: function () { return null; },`,
    `    wasmRewriteImportMap: function () { return null; },`,
    `    wasmRewriteHtml: function () { return null; },`,
    `    wasmRewriteDocument: function () { return null; },`,
    `  });`,
    `  function __require(specifier) {`,
    `    let id = String(specifier || "").trim();`,
    `    while (id.startsWith("./")) id = id.slice(2);`,
    `    if (id === "rewriter-wasm.js" && !(id in __wh_bundle_modules__)) {`,
    `      return __wh_wasm_stub__;`,
    `    }`,
    `    if (!(id in __wh_bundle_modules__)) {`,
    `      throw new Error("Missing Wormhole bundle module: " + specifier);`,
    `    }`,
    `    return __wh_bundle_modules__[id];`,
    `  }`,
    factoryBlocks.join("\n\n"),
    installSnippet,
    `  return __wh_bundle_modules__;`,
    `})(typeof globalThis !== "undefined" ? globalThis : self);`,
    "",
  ].join("\n");
}
