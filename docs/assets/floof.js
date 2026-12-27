(() => {
  const CONTROL = new Set(["if", "else", "while", "for", "match", "is", "break", "continue", "return", "do"]);
  const KEYWORDS = new Set(["using", "require", "pub", "struct", "enum", "const", "volatile", "extern", "typename", "new", "free", "attrdef"]);
  const BUILTINS = new Set(["sizeof", "typeof", "static_assert"]);
  const LITERALS = new Set(["true", "false", "null"]);
  const PRIMITIVES = new Set(["void", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "f32", "f64", "bool", "char", "usize", "ssize", "any", "typeid"]);
  const CONSTRAINTS = new Set(["integer", "signed", "unsigned", "float", "numeric", "pointer"]);

  const RULES = [
    ["comment", /\/\/[^\n]*|\/\*[\s\S]*?\*\//y],
    ["string", /"(?:\\.|[^"\\\n])*"?/y],
    ["string", /'(?:\\.|[^'\\\n])'/y],
    ["attr", /@[A-Za-z_]\w*/y],
    ["number", /0[xX][0-9a-fA-F_]*(?:\.[0-9a-fA-F_]+)?[pP][+-]?[\d_]+[fF]?|0[xX][0-9a-fA-F_]+[uUlL]*|0[bB][01_]+[uUlL]*|0[oO][0-7_]+[uUlL]*|\d[\d_]*\.[\d_]+(?:[eE][+-]?[\d_]+)?[fF]?|\d[\d_]*[eE][+-]?[\d_]+[fF]?|\d[\d_]*[uUlLfF]*/y],
    ["ident", /[A-Za-z_]\w*/y],
    ["ws", /\s+/y],
    ["op", /\.\.|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|\/=|%=|<<|>>|[-+*\/%=<>!&|^~?:]/y],
    ["punct", /[{}()\[\];,.]/y],
    ["other", /./y],
  ];

  function escape(s) {
    return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function tokenize(src) {
    const tokens = [];
    let i = 0;
    while (i < src.length) {
      for (const [type, re] of RULES) {
        re.lastIndex = i;
        const m = re.exec(src);
        if (m && m[0].length) {
          tokens.push({ type, text: m[0] });
          i += m[0].length;
          break;
        }
      }
    }
    return tokens;
  }

  function highlightFloof(src) {
    const tokens = tokenize(src);
    const modules = new Set(["libc", "core", "vendor"]);
    for (const m of src.matchAll(/^\s*(?:pub\s+)?using\s+(?:(\w+)\s*=\s*)?([\w.]+)/gm)) {
      const parts = m[2].split(".");
      parts.forEach((_, i) => modules.add(parts.slice(0, i + 1).join(".")));
      if (m[1]) modules.add(m[1]);
    }

    const next = (k) => {
      for (let j = k + 1; j < tokens.length; j++) if (tokens[j].type !== "ws") return j;
      return -1;
    };
    const prev = (k) => {
      for (let j = k - 1; j >= 0; j--) if (tokens[j].type !== "ws") return j;
      return -1;
    };
    // the dotted name that ends at token k, like core.string
    const pathAt = (k) => {
      let path = tokens[k].text;
      for (let j = prev(k); j >= 0 && tokens[j].text === "."; j = prev(j)) {
        j = prev(j);
        if (j < 0) break;
        path = tokens[j].text + "." + path;
      }
      return path;
    };
    const textAt = (k) => (k >= 0 ? tokens[k].text : "");

    // a generic argument list like <T, List<i32>> followed by "(" marks a function
    const genericCallAfter = (k) => {
      let j = next(k);
      if (textAt(j) !== "<") return false;
      let depth = 0;
      for (; j < tokens.length && j !== -1; j = next(j)) {
        const t = tokens[j].text;
        if (t === "<") depth++;
        else if (t === ">") { depth--; if (depth === 0) return textAt(next(j)) === "("; }
        else if (t === ">>") { depth -= 2; if (depth <= 0) return textAt(next(j)) === "("; }
        else if (/[;{}()=]/.test(t) || t === "&&" || t === "||") return false;
      }
      return false;
    };

    let angle = 0;
    let out = "";
    tokens.forEach((tok, k) => {
      let cls = null;
      const t = tok.text;
      if (tok.type === "ident") {
        const p = textAt(prev(k));
        const n = textAt(next(k));
        if (CONTROL.has(t)) cls = "tk-control";
        else if (KEYWORDS.has(t)) cls = "tk-keyword";
        else if (BUILTINS.has(t)) cls = "tk-builtin";
        else if (LITERALS.has(t)) cls = "tk-literal";
        else if (PRIMITIVES.has(t)) cls = "tk-primitive";
        else if (CONSTRAINTS.has(t) && angle > 0) cls = "tk-builtin";
        else if (p === "using" || (p === "=" && textAt(prev(prev(prev(k)))) === "using")) cls = "tk-module";
        else if (modules.has(pathAt(k)) && (n === "." || p === ".")) cls = "tk-module";
        else if (/^[A-Z][A-Z0-9_]+$/.test(t)) cls = "tk-const";
        else if (/^[A-Z]/.test(t) && p === "." && /^[A-Z]/.test(textAt(prev(prev(k))))) cls = "tk-variant";
        else if (/^[A-Z]/.test(t) && n !== "(") cls = "tk-type";
        else if (n === "(" || genericCallAfter(k)) cls = "tk-fn";
        else if (n === ":" && angle === 0 && /[{,]/.test(p)) cls = "tk-field";
      } else if (tok.type === "op") {
        if (t === "<" && /^[A-Za-z_]/.test(textAt(prev(k))) && /^[A-Za-z_]/.test(textAt(next(k)))) angle++;
        else if (t === ">" && angle > 0) angle--;
        cls = t === ".." ? "tk-keyword" : "tk-op";
      } else if (tok.type === "punct") {
        cls = /[{}()\[\]]/.test(t) ? "tk-bracket" : "tk-punct";
      } else if (tok.type === "string") {
        out += `<span class="tk-string">${escape(t).replace(/\{\}|\\./g, (m) => `<span class="${m === "{}" ? "tk-fmt" : "tk-escape"}">${m}</span>`)}</span>`;
        return;
      } else if (tok.type !== "ws" && tok.type !== "other") {
        cls = "tk-" + tok.type;
      }
      out += cls ? `<span class="${cls}">${escape(t)}</span>` : escape(t);
    });
    return out;
  }

  function highlightShell(src) {
    return src.split("\n").map((line) => {
      const hash = line.search(/\s#|^#/);
      let code = hash >= 0 ? line.slice(0, hash) : line;
      const comment = hash >= 0 ? line.slice(hash) : "";
      code = escape(code)
        .replace(/^(\s*)([\w.\/-]+)/, '$1<span class="tk-fn">$2</span>')
        .replace(/(\s)(--?[A-Za-z][\w-]*)/g, '$1<span class="tk-keyword">$2</span>')
        .replace(/(\s)([\w-]+\.(?:floof|o|bat|sh))/g, '$1<span class="tk-string">$2</span>');
      return code + (comment ? `<span class="tk-comment">${escape(comment)}</span>` : "");
    }).join("\n");
  }

  function run() {
    document.querySelectorAll("code.lang-floof").forEach((el) => { el.innerHTML = highlightFloof(el.textContent); });
    document.querySelectorAll("code.lang-sh").forEach((el) => { el.innerHTML = highlightShell(el.textContent); });

    document.querySelectorAll("[data-copy]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const code = btn.closest(".code-block").querySelector("code").textContent;
        try { await navigator.clipboard.writeText(code); } catch { return; }
        const old = btn.innerHTML;
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(() => { btn.innerHTML = old; btn.classList.remove("copied"); }, 1400);
      });
    });

    document.querySelectorAll("[data-tabs]").forEach((group) => {
      const buttons = group.querySelectorAll("[data-tab]");
      const panels = group.querySelectorAll("[data-panel]");
      buttons.forEach((b) => b.addEventListener("click", () => {
        buttons.forEach((x) => x.setAttribute("aria-selected", x === b));
        panels.forEach((p) => p.hidden = p.dataset.panel !== b.dataset.tab);
      }));
    });

    const toggle = document.querySelector("[data-menu-toggle]");
    const menu = document.querySelector("[data-menu]");
    if (toggle && menu) {
      toggle.addEventListener("click", () => menu.classList.toggle("open"));
      menu.querySelectorAll("a").forEach((a) => a.addEventListener("click", () => menu.classList.remove("open")));
    }

    const links = [...document.querySelectorAll("[data-spy] a[href^='#']")];
    if (links.length) {
      const targets = links.map((a) => document.getElementById(a.getAttribute("href").slice(1))).filter(Boolean);
      const update = () => {
        let current = targets[0];
        for (const t of targets) if (t.getBoundingClientRect().top < 120) current = t;
        links.forEach((a) => a.classList.toggle("active", current && a.getAttribute("href") === "#" + current.id));
      };
      document.addEventListener("scroll", update, { passive: true });
      update();
    }
  }

  window.Floof = { highlightFloof, highlightShell };
  document.readyState === "loading" ? document.addEventListener("DOMContentLoaded", run) : run();
})();
