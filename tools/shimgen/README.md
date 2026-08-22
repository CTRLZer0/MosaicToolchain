# shimgen

Generazione automatica degli shim Objective-C++ a partire dal report di `api-diff`.

- input: report JSON (`mosaic.api-diff/1`) + regole del compatibility database;
- output: sorgenti shim in `<out-dir>` (per convenzione `generated/shims/`, non committati
  finché non revisionati).

Uso:

```bash
python3 shimgen.py --diff diff.json --out-dir generated/shims
```
