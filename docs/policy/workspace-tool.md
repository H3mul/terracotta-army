# WorkspaceTool

- [1. Property `WorkspaceTool > kind`](#kind)
- [2. Property `WorkspaceTool > metadata`](#metadata)
  - [2.1. Property `WorkspaceTool > metadata > annotations`](#metadata_annotations)
    - [2.1.1. Property `WorkspaceTool > metadata > annotations > additionalProperties`](#metadata_annotations_additionalProperties)
  - [2.2. Property `WorkspaceTool > metadata > labels`](#metadata_labels)
    - [2.2.1. WorkspaceTool > metadata > labels > labels items](#metadata_labels_items)
  - [2.3. Property `WorkspaceTool > metadata > name`](#metadata_name)
- [3. Property `WorkspaceTool > pin`](#pin)
  - [3.1. Property `WorkspaceTool > pin > backend`](#pin_backend)
  - [3.2. Property `WorkspaceTool > pin > sha256`](#pin_sha256)
    - [3.2.1. Property `WorkspaceTool > pin > sha256 > additionalProperties`](#pin_sha256_additionalProperties)
  - [3.3. Property `WorkspaceTool > pin > tool`](#pin_tool)
  - [3.4. Property `WorkspaceTool > pin > version`](#pin_version)
- [4. Property `WorkspaceTool > schema`](#schema)

**Title:** WorkspaceTool

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** A file under `policy/workspace-tools/`: one extra tool the workspace may install beyond the image's vetted list. An agent asks for it with a pull request, a human merges it, and `ws tool sync` installs it at the pinned version.

| Property                 | Pattern | Type   | Deprecated | Definition          | Title/Description |
| ------------------------ | ------- | ------ | ---------- | ------------------- | ----------------- |
| + [kind](#kind )         | No      | const  | No         | -                   | Kind              |
| + [metadata](#metadata ) | No      | object | No         | In #/$defs/Metadata | Metadata          |
| + [pin](#pin )           | No      | object | No         | In #/$defs/ToolPin  | ToolPin           |
| + [schema](#schema )     | No      | const  | No         | -                   | Schema            |

## <a name="kind"></a>1. Property `WorkspaceTool > kind`

**Title:** Kind

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

**Description:** The resource type. Required.

Specific value: `"WorkspaceTool"`

## <a name="metadata"></a>2. Property `WorkspaceTool > metadata`

**Title:** Metadata

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `object`         |
| **Required**              | Yes              |
| **Additional properties** | Not allowed      |
| **Defined in**            | #/$defs/Metadata |

**Description:** The document's name, labels and annotations. Required.

| Property                                | Pattern | Type            | Deprecated | Definition | Title/Description |
| --------------------------------------- | ------- | --------------- | ---------- | ---------- | ----------------- |
| - [annotations](#metadata_annotations ) | No      | object          | No         | -          | Annotations       |
| - [labels](#metadata_labels )           | No      | array of string | No         | -          | Labels            |
| + [name](#metadata_name )               | No      | string          | No         | -          | Name              |

### <a name="metadata_annotations"></a>2.1. Property `WorkspaceTool > metadata > annotations`

**Title:** Annotations

|                           |                                                                                                   |
| ------------------------- | ------------------------------------------------------------------------------------------------- |
| **Type**                  | `object`                                                                                          |
| **Required**              | No                                                                                                |
| **Additional properties** | [Each additional property must conform to the schema](#metadata_annotations_additionalProperties) |

**Description:** Ad hoc notes for tools and people (a tool's record, an owner, a link): never selected on and never decisive, so no enforcement code reads them. Keys are lowercase with an optional namespace (`onboard.ta/verified-at`), at most 63 characters; values at most 1 KiB; 8 KiB per document; a value that looks like a credential is refused because the policy repo is public. Default: none.

| Property                                          | Pattern | Type   | Deprecated | Definition | Title/Description |
| ------------------------------------------------- | ------- | ------ | ---------- | ---------- | ----------------- |
| - [](#metadata_annotations_additionalProperties ) | No      | string | No         | -          | -                 |

#### <a name="metadata_annotations_additionalProperties"></a>2.1.1. Property `WorkspaceTool > metadata > annotations > additionalProperties`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

### <a name="metadata_labels"></a>2.2. Property `WorkspaceTool > metadata > labels`

**Title:** Labels

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |

**Description:** Free tags, and the only thing a selector reads (lowercase letters, digits, `.`, `_`, `-`). The broker and gate give them no meaning. Default: none.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be        | Description |
| -------------------------------------- | ----------- |
| [labels items](#metadata_labels_items) | -           |

#### <a name="metadata_labels_items"></a>2.2.1. WorkspaceTool > metadata > labels > labels items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

### <a name="metadata_name"></a>2.3. Property `WorkspaceTool > metadata > name`

**Title:** Name

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** The unique identifier other documents reference this one by: lowercase letters, digits, `.`, `_` and `-`, at most 63 characters, unique among documents of the same kind. Required.

## <a name="pin"></a>3. Property `WorkspaceTool > pin`

**Title:** ToolPin

|                           |                 |
| ------------------------- | --------------- |
| **Type**                  | `object`        |
| **Required**              | Yes             |
| **Additional properties** | Not allowed     |
| **Defined in**            | #/$defs/ToolPin |

**Description:** The tool, its backend and its exact version. Required.

| Property                   | Pattern | Type             | Deprecated | Definition | Title/Description |
| -------------------------- | ------- | ---------------- | ---------- | ---------- | ----------------- |
| + [backend](#pin_backend ) | No      | enum (of string) | No         | -          | Backend           |
| - [sha256](#pin_sha256 )   | No      | object           | No         | -          | Sha256            |
| + [tool](#pin_tool )       | No      | string           | No         | -          | Tool              |
| + [version](#pin_version ) | No      | string           | No         | -          | Version           |

### <a name="pin_backend"></a>3.1. Property `WorkspaceTool > pin > backend`

**Title:** Backend

|              |                    |
| ------------ | ------------------ |
| **Type**     | `enum (of string)` |
| **Required** | Yes                |

**Description:** Where the tool comes from: `aqua` (the aqua registry, which verifies its downloads), `github` (a release asset, needs `sha256`), `npm` or `pipx` (a package). No other backend is accepted: asdf plugins run arbitrary shell. Required.

Must be one of:
* "aqua"
* "github"
* "npm"
* "pipx"

### <a name="pin_sha256"></a>3.2. Property `WorkspaceTool > pin > sha256`

**Title:** Sha256

|                           |                                                                                         |
| ------------------------- | --------------------------------------------------------------------------------------- |
| **Type**                  | `object`                                                                                |
| **Required**              | No                                                                                      |
| **Additional properties** | [Each additional property must conform to the schema](#pin_sha256_additionalProperties) |

**Description:** SHA-256 of the release asset per platform (`linux-x64`, `linux-arm64`, ...), lowercase hex; `mise` refuses a download that does not match. Required for `github` and refused for the other backends (aqua, npm and pipx verify through their own registries). Default: none.

| Property                                | Pattern | Type   | Deprecated | Definition | Title/Description |
| --------------------------------------- | ------- | ------ | ---------- | ---------- | ----------------- |
| - [](#pin_sha256_additionalProperties ) | No      | string | No         | -          | -                 |

#### <a name="pin_sha256_additionalProperties"></a>3.2.1. Property `WorkspaceTool > pin > sha256 > additionalProperties`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

### <a name="pin_tool"></a>3.3. Property `WorkspaceTool > pin > tool`

**Title:** Tool

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** The tool's name at its backend: `owner/repo` for `aqua` and `github`, the package name for `npm` and `pipx`. Letters, digits, `.`, `_`, `-` (and one `@scope/` for npm) only. Required.

### <a name="pin_version"></a>3.4. Property `WorkspaceTool > pin > version`

**Title:** Version

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** One exact version, starting with a digit: no range, no `latest`, no tag that moves. Required.

## <a name="schema"></a>4. Property `WorkspaceTool > schema`

**Title:** Schema

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

**Description:** Schema version of this document. Required; an unknown version is refused.

Specific value: `1`

----------------------------------------------------------------------------------------------------------------------------
