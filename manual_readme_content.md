## Playbook Backward Compatibility

- The parameters have been added in the below-existing action. Hence, it is requested to update
  existing playbooks created in the earlier versions of the app by re-inserting | modifying |
  deleting the corresponding action blocks.

  - Detonate File - Below parameter have been added.

    - 'analysis type'
    - 'force yara analysis'

## Note:

- Detonate File and Get Report reject fractional `attempts` values; the legacy actions truncated them.
- Detonate File rejects an empty `force_yara_analysis` value instead of treating it as false.
- Successful report actions use SDK-validated parameters. `action_result.parameter` may include defaults and coerced values.
- Zero or negative `attempts` values are treated as 1 in Detonate File and Get Report.
