# Dexfuscator

Dexfuscator is a Java 21 command-line obfuscator for Fabric Minecraft mod JARs.
It is designed for Minecraft Java Edition 1.21 through 1.21.11 and focuses on
preserving Fabric metadata, mixin configuration, access wideners, nested JARs,
and other loader-sensitive resources while applying bytecode obfuscation to mod
classes.

## Features

- Class and member renaming with deterministic seed support
- String literal encryption with a bundled runtime vault
- Invocation hiding for selected platform, Minecraft, Gson, and Mojang calls
- Control-flow guards and noise methods for eligible classes
- Debug metadata stripping
- Fabric metadata, mixin, refmap, manifest, service, license, and access widener preservation
- Mixin subpackage detection for configs that use entries such as `accessor.TargetAccessor`
- Stack-frame recomputation with hierarchy support for main classes and nested dependency JARs
- Optional watermark metadata and class watermarking
- Optional mapping file emission

## Requirements

- Java 21
- A Fabric mod JAR targeting Minecraft 1.21 through 1.21.11

## Build

```bash
./gradlew installDist
```

The executable is written to:

```bash
build/install/dexfuscator/bin/dexfuscator
```

Run the test suite with:

```bash
./gradlew test
```

## Usage

```bash
build/install/dexfuscator/bin/dexfuscator input.jar -o output.jar
```

With an explicit profile:

```bash
build/install/dexfuscator/bin/dexfuscator input.jar -o output.jar --profile aggressive
```

With a configuration file:

```bash
build/install/dexfuscator/bin/dexfuscator input.jar -o output.jar --config dexfuscator.yml
```

The input and output paths must be different.

## Profiles

Dexfuscator provides three profiles:

- `safe`: conservative renaming and transforms
- `balanced`: broader transforms while preserving loader-sensitive classes
- `aggressive`: maximum available transforms for eligible non-excluded classes

Fabric mixin classes are excluded from obfuscation. Entrypoint metadata and core
resources are preserved so Fabric Loader can still resolve the mod.

## Configuration

Example `dexfuscator.yml`:

```yaml
profile: aggressive
seed: auto
watermark:
  enabled: true
  owner: Dex
  file: watermark.txt
rename:
  enabled: true
  keep:
    - "com.example.api.**"
strings:
  enabled: true
controlFlow:
  enabled: true
debug:
  keepLineNumbers: true
output:
  mappingFile: false
```

### Options

`profile`
: `safe`, `balanced`, or `aggressive`.

`seed`
: Seed used for deterministic names. `auto` uses the built-in default seed.

`watermark.enabled`
: Enables JAR watermark metadata and class watermarking for eligible classes.

`watermark.owner`
: Owner label stored in watermark metadata.

`watermark.file`
: Optional text file used as watermark payload.

`rename.enabled`
: Enables class, method, and field renaming.

`rename.keep`
: Glob-style internal-name rules for packages/classes that should not be renamed.

`strings.enabled`
: Enables string literal encryption.

`controlFlow.enabled`
: Enables control-flow and noise transforms.

`debug.keepLineNumbers`
: Keeps line numbers while stripping other debug metadata.

`output.mappingFile`
: Writes `META-INF/dexfuscator-mappings.txt` into the output JAR.

## Keep Rules

Keep rules use dotted package/class syntax and support `**` for package trees.

```yaml
rename:
  keep:
    - "com.example.api.**"
    - "com.example.PublicEntrypoint"
```

Use keep rules for classes referenced reflectively by external code, plugin
systems, command frameworks, serializers, or native integrations.

## Fabric Compatibility

Dexfuscator preserves resources and class names that Fabric and Mixin require,
including:

- `fabric.mod.json`
- declared mixin config files
- refmap JSON files
- access wideners
- `META-INF/MANIFEST.MF`
- `META-INF/services/**`
- license and readme resources

Mixin config entries in subpackages are resolved relative to the config package.
For example, with `package: lol.ethane.mixin`, an entry named
`accessor.TargetAccessor` is preserved as
`lol.ethane.mixin.accessor.TargetAccessor`.

## Notes

Obfuscation changes bytecode structure. Test every output JAR in the target
Minecraft and Fabric Loader version before release.

If a mod relies on reflection, generated class names, serialization by field
name, or external code loading classes by name, add explicit keep rules for that
surface.

## License

Dexfuscator is licensed under the MIT License. See [LICENSE](LICENSE).
