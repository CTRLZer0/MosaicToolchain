# shimgen

Automatically generates Objective-C++ compatibility shims from an `api-diff` report.

- input: `mosaic.api-diff/1` JSON report plus compatibility-database rules;
- output: generated shim sources under `<out-dir>` (by convention `generated/shims/`), which should not be committed until they have been reviewed.

## Usage

```bash
python3 shimgen.py --diff diff.json --out-dir generated/shims
```
