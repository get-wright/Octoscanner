# Declare library knowledge in vocab files instead of plugging in code

How a library function moves taint is declared as **Library model**s in YAML vocab files, one format for the models shipped with `octoscanner` and for those a user supplies with `--vocab <folder>`. The shipped files live in `crates/octo-lang/vocab/` and are built into the binary. We considered letting users plug in their own code, which could express anything, and rejected it for v1: findings must be identical for any `--jobs` value and between `watch` and a cold scan, and time and memory limits must hold, none of which we can guarantee for foreign code. Plugins would also turn internal types into a public contract, and Rust has no stable ABI for loading them.

## Consequences

- A model can state only what the format covers: flows, callbacks, and returned types. Library behaviour outside that needs an extension of the format, so files carry a `version`.
- A model describes behaviour that holds for every **Rule**. **Taint source**s, **Taint sink**s, and **Sanitizer**s stay in rules.
- A vocab folder inside the scanned project is never picked up by itself, because a change under review could use it to hide its own finding.
- Sandboxed WebAssembly modules remain possible later if the format proves too narrow.
