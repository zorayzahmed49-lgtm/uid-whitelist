# Free Fire AES key candidates

The relay requires `AES_KEY` and `AES_IV` at boot. Keys rotate with game builds.
Use `tools/test_key.py` against a real MajorLogin capture to verify which pair works.

## Candidate A — legacy / widely used (base64 source)

| | Value |
|---|---|
| Source | Multiple public FF API repos (base64) |
| Key (ASCII) | `Yg&tc%DEuh6%Zc^8` |
| IV (ASCII) | `6oyZDr22E3ychjM%` |
| Key (base64) | `WWcmdGMlREV1aDYlWmNeOA==` |
| IV (base64) | `Nm95WkRyMjJFM3ljaGpNJQ==` |
| Key (hex) | `5967267463254445756836255a635e38` |
| IV (hex) | `366f795a4472323245337963686a4d25` |

```bash
export AES_KEY='Yg&tc%DEuh6%Zc^8'
export AES_IV='6oyZDr22E3ychjM%'
# or hex:
export AES_KEY=5967267463254445756836255a635e38
export AES_IV=366f795a4472323245337963686a4d25
```

## Candidate B — labeled OB56 in public token generators

| | Value |
|---|---|
| Source | `rajibmia32/ff-jwt-token` (OB56) |
| Key (ASCII) | `4>!?DMF*4U+:T$.4` |
| IV (ASCII) | `tru1*eN!tIC.b}j~` |
| Key (hex) | `343e213f444d462a34552b3a54242e34` |
| IV (hex) | `747275312a654e217449432e627d6a7e` |

```bash
export AES_KEY='4>!?DMF*4U+:T$.4'
export AES_IV='tru1*eN!tIC.b}j~'
```

## Verify a capture

```bash
python tools/test_key.py --hex '<MajorLogin body hex>'
# or
python tools/test_key.py --file captures/major.bin
```

The tool reports which candidate unpads successfully and looks like valid protobuf.
