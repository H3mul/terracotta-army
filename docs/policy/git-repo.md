# GitRepo

- [1. Property `GitRepo > grants`](#grants)
  - [1.1. Property `GitRepo > grants > anyOf > GrantsOverride`](#grants_anyOf_i0)
    - [1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push`](#grants_anyOf_i0_push)
      - [1.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride`](#grants_anyOf_i0_push_anyOf_i0)
        - [1.1.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_delete`](#grants_anyOf_i0_push_anyOf_i0_allow_delete)
          - [1.1.1.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_delete > anyOf > item 0`](#grants_anyOf_i0_push_anyOf_i0_allow_delete_anyOf_i0)
          - [1.1.1.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_delete > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_allow_delete_anyOf_i1)
        - [1.1.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_force`](#grants_anyOf_i0_push_anyOf_i0_allow_force)
          - [1.1.1.1.2.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_force > anyOf > item 0`](#grants_anyOf_i0_push_anyOf_i0_allow_force_anyOf_i0)
          - [1.1.1.1.2.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_force > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_allow_force_anyOf_i1)
        - [1.1.1.1.3. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allowed_refs`](#grants_anyOf_i0_push_anyOf_i0_allowed_refs)
          - [1.1.1.1.3.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allowed_refs > anyOf > item 0`](#grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i0)
            - [1.1.1.1.3.1.1. GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allowed_refs > anyOf > item 0 > item 0 items](#grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i0_items)
          - [1.1.1.1.3.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allowed_refs > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i1)
        - [1.1.1.1.4. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > ci_read`](#grants_anyOf_i0_push_anyOf_i0_ci_read)
          - [1.1.1.1.4.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > ci_read > anyOf > item 0`](#grants_anyOf_i0_push_anyOf_i0_ci_read_anyOf_i0)
          - [1.1.1.1.4.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > ci_read > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_ci_read_anyOf_i1)
        - [1.1.1.1.5. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > denied_refs`](#grants_anyOf_i0_push_anyOf_i0_denied_refs)
          - [1.1.1.1.5.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > denied_refs > anyOf > item 0`](#grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i0)
            - [1.1.1.1.5.1.1. GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > denied_refs > anyOf > item 0 > item 0 items](#grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i0_items)
          - [1.1.1.1.5.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > denied_refs > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i1)
        - [1.1.1.1.6. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > enabled`](#grants_anyOf_i0_push_anyOf_i0_enabled)
          - [1.1.1.1.6.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > enabled > anyOf > item 0`](#grants_anyOf_i0_push_anyOf_i0_enabled_anyOf_i0)
          - [1.1.1.1.6.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > enabled > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_enabled_anyOf_i1)
        - [1.1.1.1.7. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits`](#grants_anyOf_i0_push_anyOf_i0_limits)
          - [1.1.1.1.7.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > PushLimitsOverride`](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0)
            - [1.1.1.1.7.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > PushLimitsOverride > per_repo_per_day`](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day)
              - [1.1.1.1.7.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > PushLimitsOverride > per_repo_per_day > anyOf > item 0`](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day_anyOf_i0)
              - [1.1.1.1.7.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > PushLimitsOverride > per_repo_per_day > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day_anyOf_i1)
          - [1.1.1.1.7.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i1)
        - [1.1.1.1.8. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > paths`](#grants_anyOf_i0_push_anyOf_i0_paths)
          - [1.1.1.1.8.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > paths > anyOf > item 0`](#grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i0)
            - [1.1.1.1.8.1.1. GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > paths > anyOf > item 0 > item 0 items](#grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i0_items)
          - [1.1.1.1.8.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > paths > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i1)
      - [1.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > item 1`](#grants_anyOf_i0_push_anyOf_i1)
    - [1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > read`](#grants_anyOf_i0_read)
      - [1.1.2.1. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride`](#grants_anyOf_i0_read_anyOf_i0)
        - [1.1.2.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > enabled`](#grants_anyOf_i0_read_anyOf_i0_enabled)
          - [1.1.2.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > enabled > anyOf > item 0`](#grants_anyOf_i0_read_anyOf_i0_enabled_anyOf_i0)
          - [1.1.2.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > enabled > anyOf > item 1`](#grants_anyOf_i0_read_anyOf_i0_enabled_anyOf_i1)
        - [1.1.2.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > ttl`](#grants_anyOf_i0_read_anyOf_i0_ttl)
          - [1.1.2.1.2.1. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > ttl > anyOf > item 0`](#grants_anyOf_i0_read_anyOf_i0_ttl_anyOf_i0)
          - [1.1.2.1.2.2. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > ttl > anyOf > item 1`](#grants_anyOf_i0_read_anyOf_i0_ttl_anyOf_i1)
      - [1.1.2.2. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > item 1`](#grants_anyOf_i0_read_anyOf_i1)
  - [1.2. Property `GitRepo > grants > anyOf > item 1`](#grants_anyOf_i1)
- [2. Property `GitRepo > kind`](#kind)
- [3. Property `GitRepo > metadata`](#metadata)
  - [3.1. Property `GitRepo > metadata > annotations`](#metadata_annotations)
    - [3.1.1. Property `GitRepo > metadata > annotations > additionalProperties`](#metadata_annotations_additionalProperties)
  - [3.2. Property `GitRepo > metadata > labels`](#metadata_labels)
    - [3.2.1. GitRepo > metadata > labels > labels items](#metadata_labels_items)
  - [3.3. Property `GitRepo > metadata > name`](#metadata_name)
- [4. Property `GitRepo > notify`](#notify)
  - [4.1. Property `GitRepo > notify > anyOf > NotifyOverride`](#notify_anyOf_i0)
    - [4.1.1. Property `GitRepo > notify > anyOf > NotifyOverride > channel`](#notify_anyOf_i0_channel)
      - [4.1.1.1. Property `GitRepo > notify > anyOf > NotifyOverride > channel > anyOf > item 0`](#notify_anyOf_i0_channel_anyOf_i0)
      - [4.1.1.2. Property `GitRepo > notify > anyOf > NotifyOverride > channel > anyOf > item 1`](#notify_anyOf_i0_channel_anyOf_i1)
    - [4.1.2. Property `GitRepo > notify > anyOf > NotifyOverride > events`](#notify_anyOf_i0_events)
      - [4.1.2.1. Property `GitRepo > notify > anyOf > NotifyOverride > events > anyOf > item 0`](#notify_anyOf_i0_events_anyOf_i0)
        - [4.1.2.1.1. GitRepo > notify > anyOf > NotifyOverride > events > anyOf > item 0 > NotifyEvent](#notify_anyOf_i0_events_anyOf_i0_items)
      - [4.1.2.2. Property `GitRepo > notify > anyOf > NotifyOverride > events > anyOf > item 1`](#notify_anyOf_i0_events_anyOf_i1)
    - [4.1.3. Property `GitRepo > notify > anyOf > NotifyOverride > hold_minutes`](#notify_anyOf_i0_hold_minutes)
      - [4.1.3.1. Property `GitRepo > notify > anyOf > NotifyOverride > hold_minutes > anyOf > item 0`](#notify_anyOf_i0_hold_minutes_anyOf_i0)
      - [4.1.3.2. Property `GitRepo > notify > anyOf > NotifyOverride > hold_minutes > anyOf > item 1`](#notify_anyOf_i0_hold_minutes_anyOf_i1)
  - [4.2. Property `GitRepo > notify > anyOf > item 1`](#notify_anyOf_i1)
- [5. Property `GitRepo > project`](#project)
  - [5.1. Property `GitRepo > project > anyOf > item 0`](#project_anyOf_i0)
  - [5.2. Property `GitRepo > project > anyOf > item 1`](#project_anyOf_i1)
- [6. Property `GitRepo > repo`](#repo)
- [7. Property `GitRepo > schema`](#schema)

**Title:** GitRepo

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** A member repo. A repo with no document is denied everything; one with a bare document inherits the GitBroker's defaults.

| Property                 | Pattern | Type        | Deprecated | Definition          | Title/Description                                                                                 |
| ------------------------ | ------- | ----------- | ---------- | ------------------- | ------------------------------------------------------------------------------------------------- |
| - [grants](#grants )     | No      | Combination | No         | -                   | Overrides the GitBroker's grants for this repo, key by key. Default: inherit all of them.         |
| + [kind](#kind )         | No      | const       | No         | -                   | Kind                                                                                              |
| + [metadata](#metadata ) | No      | object      | No         | In #/$defs/Metadata | Metadata                                                                                          |
| - [notify](#notify )     | No      | Combination | No         | -                   | Overrides the GitBroker's notification settings for this repo, key by key. Default: inherit them. |
| - [project](#project )   | No      | Combination | No         | -                   | Project                                                                                           |
| + [repo](#repo )         | No      | string      | No         | -                   | Repo                                                                                              |
| + [schema](#schema )     | No      | const       | No         | -                   | Schema                                                                                            |

## <a name="grants"></a>1. Property `GitRepo > grants`

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides the GitBroker's grants for this repo, key by key. Default: inherit all of them.

| Any of(Option)                     |
| ---------------------------------- |
| [GrantsOverride](#grants_anyOf_i0) |
| [item 1](#grants_anyOf_i1)         |

### <a name="grants_anyOf_i0"></a>1.1. Property `GitRepo > grants > anyOf > GrantsOverride`

**Title:** GrantsOverride

|                           |                        |
| ------------------------- | ---------------------- |
| **Type**                  | `object`               |
| **Required**              | No                     |
| **Additional properties** | Not allowed            |
| **Defined in**            | #/$defs/GrantsOverride |

**Description:** A repo's grants: a block it omits, or a key it leaves out, is inherited from the GitBroker.

| Property                         | Pattern | Type        | Deprecated | Definition | Title/Description                                                                   |
| -------------------------------- | ------- | ----------- | ---------- | ---------- | ----------------------------------------------------------------------------------- |
| - [push](#grants_anyOf_i0_push ) | No      | Combination | No         | -          | Overrides push settings for this repo, key by key. Default: inherit the root block. |
| - [read](#grants_anyOf_i0_read ) | No      | Combination | No         | -          | Overrides read settings for this repo, key by key. Default: inherit the root block. |

#### <a name="grants_anyOf_i0_push"></a>1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push`

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides push settings for this repo, key by key. Default: inherit the root block.

| Any of(Option)                                 |
| ---------------------------------------------- |
| [PushOverride](#grants_anyOf_i0_push_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i1)       |

##### <a name="grants_anyOf_i0_push_anyOf_i0"></a>1.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride`

**Title:** PushOverride

|                           |                      |
| ------------------------- | -------------------- |
| **Type**                  | `object`             |
| **Required**              | No                   |
| **Additional properties** | Not allowed          |
| **Defined in**            | #/$defs/PushOverride |

**Description:** A repo's push settings: each key it sets overrides the root's.

| Property                                                       | Pattern | Type        | Deprecated | Definition | Title/Description                                                    |
| -------------------------------------------------------------- | ------- | ----------- | ---------- | ---------- | -------------------------------------------------------------------- |
| - [allow_delete](#grants_anyOf_i0_push_anyOf_i0_allow_delete ) | No      | Combination | No         | -          | Allow Delete                                                         |
| - [allow_force](#grants_anyOf_i0_push_anyOf_i0_allow_force )   | No      | Combination | No         | -          | Allow Force                                                          |
| - [allowed_refs](#grants_anyOf_i0_push_anyOf_i0_allowed_refs ) | No      | Combination | No         | -          | Allowed Refs                                                         |
| - [ci_read](#grants_anyOf_i0_push_anyOf_i0_ci_read )           | No      | Combination | No         | -          | Ci Read                                                              |
| - [denied_refs](#grants_anyOf_i0_push_anyOf_i0_denied_refs )   | No      | Combination | No         | -          | Denied Refs                                                          |
| - [enabled](#grants_anyOf_i0_push_anyOf_i0_enabled )           | No      | Combination | No         | -          | Enabled                                                              |
| - [limits](#grants_anyOf_i0_push_anyOf_i0_limits )             | No      | Combination | No         | -          | Overrides this repo's push limits. Default: inherit the root values. |
| - [paths](#grants_anyOf_i0_push_anyOf_i0_paths )               | No      | Combination | No         | -          | Paths                                                                |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allow_delete"></a>1.1.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_delete`

**Title:** Allow Delete

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides whether non-default refs may be deleted on this repo. Default: inherit the root value.

| Any of(Option)                                                 |
| -------------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_push_anyOf_i0_allow_delete_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_allow_delete_anyOf_i1) |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allow_delete_anyOf_i0"></a>1.1.1.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_delete > anyOf > item 0`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allow_delete_anyOf_i1"></a>1.1.1.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_delete > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allow_force"></a>1.1.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_force`

**Title:** Allow Force

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides whether non-default refs may be force-pushed on this repo. Default: inherit the root value.

| Any of(Option)                                                |
| ------------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_push_anyOf_i0_allow_force_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_allow_force_anyOf_i1) |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allow_force_anyOf_i0"></a>1.1.1.1.2.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_force > anyOf > item 0`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allow_force_anyOf_i1"></a>1.1.1.1.2.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allow_force > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allowed_refs"></a>1.1.1.1.3. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allowed_refs`

**Title:** Allowed Refs

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides (replaces) the allowed refs for this repo. Default: inherit the root value.

| Any of(Option)                                                 |
| -------------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i1) |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i0"></a>1.1.1.1.3.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allowed_refs > anyOf > item 0`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                                            | Description |
| -------------------------------------------------------------------------- | ----------- |
| [item 0 items](#grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i0_items) | -           |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i0_items"></a>1.1.1.1.3.1.1. GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allowed_refs > anyOf > item 0 > item 0 items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

###### <a name="grants_anyOf_i0_push_anyOf_i0_allowed_refs_anyOf_i1"></a>1.1.1.1.3.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > allowed_refs > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_push_anyOf_i0_ci_read"></a>1.1.1.1.4. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > ci_read`

**Title:** Ci Read

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides whether read tokens for this repo also read checks and runs. Default: inherit the root value.

| Any of(Option)                                            |
| --------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_push_anyOf_i0_ci_read_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_ci_read_anyOf_i1) |

###### <a name="grants_anyOf_i0_push_anyOf_i0_ci_read_anyOf_i0"></a>1.1.1.1.4.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > ci_read > anyOf > item 0`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |

###### <a name="grants_anyOf_i0_push_anyOf_i0_ci_read_anyOf_i1"></a>1.1.1.1.4.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > ci_read > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_push_anyOf_i0_denied_refs"></a>1.1.1.1.5. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > denied_refs`

**Title:** Denied Refs

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides (replaces) the denied refs for this repo; `[]` clears the root's. Default: inherit the root value.

| Any of(Option)                                                |
| ------------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i1) |

###### <a name="grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i0"></a>1.1.1.1.5.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > denied_refs > anyOf > item 0`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                                           | Description |
| ------------------------------------------------------------------------- | ----------- |
| [item 0 items](#grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i0_items) | -           |

###### <a name="grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i0_items"></a>1.1.1.1.5.1.1. GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > denied_refs > anyOf > item 0 > item 0 items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

###### <a name="grants_anyOf_i0_push_anyOf_i0_denied_refs_anyOf_i1"></a>1.1.1.1.5.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > denied_refs > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_push_anyOf_i0_enabled"></a>1.1.1.1.6. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > enabled`

**Title:** Enabled

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides whether the gate accepts pushes for this repo. Default: inherit the root value.

| Any of(Option)                                            |
| --------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_push_anyOf_i0_enabled_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_enabled_anyOf_i1) |

###### <a name="grants_anyOf_i0_push_anyOf_i0_enabled_anyOf_i0"></a>1.1.1.1.6.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > enabled > anyOf > item 0`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |

###### <a name="grants_anyOf_i0_push_anyOf_i0_enabled_anyOf_i1"></a>1.1.1.1.6.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > enabled > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_push_anyOf_i0_limits"></a>1.1.1.1.7. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits`

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides this repo's push limits. Default: inherit the root values.

| Any of(Option)                                                       |
| -------------------------------------------------------------------- |
| [PushLimitsOverride](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i1)             |

###### <a name="grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0"></a>1.1.1.1.7.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > PushLimitsOverride`

**Title:** PushLimitsOverride

|                           |                            |
| ------------------------- | -------------------------- |
| **Type**                  | `object`                   |
| **Required**              | No                         |
| **Additional properties** | Not allowed                |
| **Defined in**            | #/$defs/PushLimitsOverride |

**Description:** A repo's push limits: only the per-repo one may be overridden.

| Property                                                                               | Pattern | Type        | Deprecated | Definition | Title/Description |
| -------------------------------------------------------------------------------------- | ------- | ----------- | ---------- | ---------- | ----------------- |
| - [per_repo_per_day](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day ) | No      | Combination | No         | -          | Per Repo Per Day  |

###### <a name="grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day"></a>1.1.1.1.7.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > PushLimitsOverride > per_repo_per_day`

**Title:** Per Repo Per Day

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides the pushes per rolling 24 hours for this repo. Default: inherit the root value.

| Any of(Option)                                                                     |
| ---------------------------------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day_anyOf_i1) |

###### <a name="grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day_anyOf_i0"></a>1.1.1.1.7.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > PushLimitsOverride > per_repo_per_day > anyOf > item 0`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 1 |

###### <a name="grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i0_per_repo_per_day_anyOf_i1"></a>1.1.1.1.7.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > PushLimitsOverride > per_repo_per_day > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_push_anyOf_i0_limits_anyOf_i1"></a>1.1.1.1.7.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > limits > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_push_anyOf_i0_paths"></a>1.1.1.1.8. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > paths`

**Title:** Paths

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides (replaces) the path scope for this repo. Default: inherit the root value, which may be the whole repo.

| Any of(Option)                                          |
| ------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i0) |
| [item 1](#grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i1) |

###### <a name="grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i0"></a>1.1.1.1.8.1. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > paths > anyOf > item 0`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                                     | Description |
| ------------------------------------------------------------------- | ----------- |
| [item 0 items](#grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i0_items) | -           |

###### <a name="grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i0_items"></a>1.1.1.1.8.1.1. GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > paths > anyOf > item 0 > item 0 items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

###### <a name="grants_anyOf_i0_push_anyOf_i0_paths_anyOf_i1"></a>1.1.1.1.8.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > PushOverride > paths > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

##### <a name="grants_anyOf_i0_push_anyOf_i1"></a>1.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > push > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

#### <a name="grants_anyOf_i0_read"></a>1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > read`

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides read settings for this repo, key by key. Default: inherit the root block.

| Any of(Option)                                 |
| ---------------------------------------------- |
| [ReadOverride](#grants_anyOf_i0_read_anyOf_i0) |
| [item 1](#grants_anyOf_i0_read_anyOf_i1)       |

##### <a name="grants_anyOf_i0_read_anyOf_i0"></a>1.1.2.1. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride`

**Title:** ReadOverride

|                           |                      |
| ------------------------- | -------------------- |
| **Type**                  | `object`             |
| **Required**              | No                   |
| **Additional properties** | Not allowed          |
| **Defined in**            | #/$defs/ReadOverride |

**Description:** A repo's read settings: each key it sets overrides the root's.

| Property                                             | Pattern | Type        | Deprecated | Definition | Title/Description |
| ---------------------------------------------------- | ------- | ----------- | ---------- | ---------- | ----------------- |
| - [enabled](#grants_anyOf_i0_read_anyOf_i0_enabled ) | No      | Combination | No         | -          | Enabled           |
| - [ttl](#grants_anyOf_i0_read_anyOf_i0_ttl )         | No      | Combination | No         | -          | Ttl               |

###### <a name="grants_anyOf_i0_read_anyOf_i0_enabled"></a>1.1.2.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > enabled`

**Title:** Enabled

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides whether the sandbox may read this repo. Default: inherit the root value.

| Any of(Option)                                            |
| --------------------------------------------------------- |
| [item 0](#grants_anyOf_i0_read_anyOf_i0_enabled_anyOf_i0) |
| [item 1](#grants_anyOf_i0_read_anyOf_i0_enabled_anyOf_i1) |

###### <a name="grants_anyOf_i0_read_anyOf_i0_enabled_anyOf_i0"></a>1.1.2.1.1.1. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > enabled > anyOf > item 0`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |

###### <a name="grants_anyOf_i0_read_anyOf_i0_enabled_anyOf_i1"></a>1.1.2.1.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > enabled > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

###### <a name="grants_anyOf_i0_read_anyOf_i0_ttl"></a>1.1.2.1.2. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > ttl`

**Title:** Ttl

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides the read credential lifetime for this repo. Default: inherit the root value.

| Any of(Option)                                        |
| ----------------------------------------------------- |
| [item 0](#grants_anyOf_i0_read_anyOf_i0_ttl_anyOf_i0) |
| [item 1](#grants_anyOf_i0_read_anyOf_i0_ttl_anyOf_i1) |

###### <a name="grants_anyOf_i0_read_anyOf_i0_ttl_anyOf_i0"></a>1.1.2.1.2.1. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > ttl > anyOf > item 0`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

###### <a name="grants_anyOf_i0_read_anyOf_i0_ttl_anyOf_i1"></a>1.1.2.1.2.2. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > ReadOverride > ttl > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

##### <a name="grants_anyOf_i0_read_anyOf_i1"></a>1.1.2.2. Property `GitRepo > grants > anyOf > GrantsOverride > read > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

### <a name="grants_anyOf_i1"></a>1.2. Property `GitRepo > grants > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

## <a name="kind"></a>2. Property `GitRepo > kind`

**Title:** Kind

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

**Description:** The resource type. Required.

Specific value: `"GitRepo"`

## <a name="metadata"></a>3. Property `GitRepo > metadata`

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

### <a name="metadata_annotations"></a>3.1. Property `GitRepo > metadata > annotations`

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

#### <a name="metadata_annotations_additionalProperties"></a>3.1.1. Property `GitRepo > metadata > annotations > additionalProperties`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

### <a name="metadata_labels"></a>3.2. Property `GitRepo > metadata > labels`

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

#### <a name="metadata_labels_items"></a>3.2.1. GitRepo > metadata > labels > labels items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

### <a name="metadata_name"></a>3.3. Property `GitRepo > metadata > name`

**Title:** Name

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** The unique identifier other documents reference this one by: lowercase letters, digits, `.`, `_` and `-`, at most 63 characters, unique among documents of the same kind. Required.

## <a name="notify"></a>4. Property `GitRepo > notify`

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides the GitBroker's notification settings for this repo, key by key. Default: inherit them.

| Any of(Option)                     |
| ---------------------------------- |
| [NotifyOverride](#notify_anyOf_i0) |
| [item 1](#notify_anyOf_i1)         |

### <a name="notify_anyOf_i0"></a>4.1. Property `GitRepo > notify > anyOf > NotifyOverride`

**Title:** NotifyOverride

|                           |                        |
| ------------------------- | ---------------------- |
| **Type**                  | `object`               |
| **Required**              | No                     |
| **Additional properties** | Not allowed            |
| **Defined in**            | #/$defs/NotifyOverride |

**Description:** A repo's notification settings: each key it sets overrides the GitBroker's.

| Property                                         | Pattern | Type        | Deprecated | Definition | Title/Description |
| ------------------------------------------------ | ------- | ----------- | ---------- | ---------- | ----------------- |
| - [channel](#notify_anyOf_i0_channel )           | No      | Combination | No         | -          | Channel           |
| - [events](#notify_anyOf_i0_events )             | No      | Combination | No         | -          | Events            |
| - [hold_minutes](#notify_anyOf_i0_hold_minutes ) | No      | Combination | No         | -          | Hold Minutes      |

#### <a name="notify_anyOf_i0_channel"></a>4.1.1. Property `GitRepo > notify > anyOf > NotifyOverride > channel`

**Title:** Channel

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides the root channel for this repo. Default: inherit the root value.

| Any of(Option)                              |
| ------------------------------------------- |
| [item 0](#notify_anyOf_i0_channel_anyOf_i0) |
| [item 1](#notify_anyOf_i0_channel_anyOf_i1) |

##### <a name="notify_anyOf_i0_channel_anyOf_i0"></a>4.1.1.1. Property `GitRepo > notify > anyOf > NotifyOverride > channel > anyOf > item 0`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

| Restrictions                      |                                                                                                                   |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| **Must match regular expression** | ```^[a-z0-9][a-z0-9_-]{0,63}$``` [Test](https://regex101.com/?regex=%5E%5Ba-z0-9%5D%5Ba-z0-9_-%5D%7B0%2C63%7D%24) |

##### <a name="notify_anyOf_i0_channel_anyOf_i1"></a>4.1.1.2. Property `GitRepo > notify > anyOf > NotifyOverride > channel > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

#### <a name="notify_anyOf_i0_events"></a>4.1.2. Property `GitRepo > notify > anyOf > NotifyOverride > events`

**Title:** Events

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides the root event list for this repo (it replaces it; `[]` is silence). Default: inherit the root value.

| Any of(Option)                             |
| ------------------------------------------ |
| [item 0](#notify_anyOf_i0_events_anyOf_i0) |
| [item 1](#notify_anyOf_i0_events_anyOf_i1) |

##### <a name="notify_anyOf_i0_events_anyOf_i0"></a>4.1.2.1. Property `GitRepo > notify > anyOf > NotifyOverride > events > anyOf > item 0`

|              |         |
| ------------ | ------- |
| **Type**     | `array` |
| **Required** | No      |

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                       | Description                                   |
| ----------------------------------------------------- | --------------------------------------------- |
| [NotifyEvent](#notify_anyOf_i0_events_anyOf_i0_items) | The pull-request events a repo can notify on. |

###### <a name="notify_anyOf_i0_events_anyOf_i0_items"></a>4.1.2.1.1. GitRepo > notify > anyOf > NotifyOverride > events > anyOf > item 0 > NotifyEvent

**Title:** NotifyEvent

|                |                     |
| -------------- | ------------------- |
| **Type**       | `enum (of string)`  |
| **Required**   | No                  |
| **Defined in** | #/$defs/NotifyEvent |

**Description:** The pull-request events a repo can notify on.

Must be one of:
* "pr_open"
* "pr_merged"
* "pr_stalled"

##### <a name="notify_anyOf_i0_events_anyOf_i1"></a>4.1.2.2. Property `GitRepo > notify > anyOf > NotifyOverride > events > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

#### <a name="notify_anyOf_i0_hold_minutes"></a>4.1.3. Property `GitRepo > notify > anyOf > NotifyOverride > hold_minutes`

**Title:** Hold Minutes

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** Overrides how long a `pr_open` notice is held for CI. Default: inherit the root value, else 10 (a `pr_merged` repo) or 30.

| Any of(Option)                                   |
| ------------------------------------------------ |
| [item 0](#notify_anyOf_i0_hold_minutes_anyOf_i0) |
| [item 1](#notify_anyOf_i0_hold_minutes_anyOf_i1) |

##### <a name="notify_anyOf_i0_hold_minutes_anyOf_i0"></a>4.1.3.1. Property `GitRepo > notify > anyOf > NotifyOverride > hold_minutes > anyOf > item 0`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |

| Restrictions |           |
| ------------ | --------- |
| **Minimum**  | &ge; 0    |
| **Maximum**  | &le; 1440 |

##### <a name="notify_anyOf_i0_hold_minutes_anyOf_i1"></a>4.1.3.2. Property `GitRepo > notify > anyOf > NotifyOverride > hold_minutes > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

### <a name="notify_anyOf_i1"></a>4.2. Property `GitRepo > notify > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

## <a name="project"></a>5. Property `GitRepo > project`

**Title:** Project

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `null`           |

**Description:** The project this repo belongs to, by name; a project's repo list is derived from these. Default: none.

| Any of(Option)              |
| --------------------------- |
| [item 0](#project_anyOf_i0) |
| [item 1](#project_anyOf_i1) |

### <a name="project_anyOf_i0"></a>5.1. Property `GitRepo > project > anyOf > item 0`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

### <a name="project_anyOf_i1"></a>5.2. Property `GitRepo > project > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

## <a name="repo"></a>6. Property `GitRepo > repo`

**Title:** Repo

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** The actual remote, host-qualified and lowercase: `github.com/owner/name`. Only github.com is served today. One document may claim a remote. Required.

## <a name="schema"></a>7. Property `GitRepo > schema`

**Title:** Schema

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

**Description:** Schema version of this document. Required; an unknown version is refused.

Specific value: `1`

----------------------------------------------------------------------------------------------------------------------------
