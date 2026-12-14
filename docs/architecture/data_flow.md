# LSVF Data Flow

## 1. Assessment Workflow

```mermaid
flowchart TD
    A[Start Assessment] --> B[Load Target Inventory]
    B --> C[Load Security Controls]
    C --> D[Establish SSH Connection]
    D --> E[Execute Assessment Command]
    E --> F{Execution Successful?}
    F -->|No| G[ERROR]
    F -->|Yes| H{Expected Condition Satisfied?}
    H -->|Yes| I[PASS]
    H -->|No| J[FAIL]
    G --> K[Store Result]
    I --> K
    J --> K
    K --> L{More Controls?}
    L -->|Yes| E
    L -->|No| M[Calculate Metrics]
    M --> N[Display Results]
    N --> O[Generate Optional Reports]
    O --> P[Return Exit Code]
```

## 2. Remediation Workflow

```mermaid
flowchart TD
    A[Start Remediation] --> B[Validate Target and Mode]
    B --> C[Initial Assessment]
    C --> D{Assessment Valid?}
    D -->|No| E[Abort]
    D -->|Yes| F[Select Eligible Failed Controls]
    F --> G{Remediation Available?}
    G -->|No| H[Final Assessment]
    G -->|Yes| I[Order Controls by Risk]
    I --> J{Execution Mode}
    J -->|CHECK| K[Execute Ansible Check Mode]
    J -->|APPLY| L[Execute Ansible Playbook]
    L --> M[Reassess Target]
    M --> N[Evaluate Remediation Outcome]
    K --> O[Record Outcome]
    N --> O
    O --> P{Execution or Outcome Failed?}
    P -->|Yes| H
    P -->|No| Q{More Eligible Controls?}
    Q -->|Yes| J
    Q -->|No| H
    H --> R[Calculate Final Metrics]
    R --> S[Generate Optional Reports]
    S --> T[Return Exit Code]
```

## 3. Assessment Metrics

Compliance is calculated using successfully evaluated
controls:

Compliance = PASS / (PASS + FAIL) * 100

Assessment coverage measures the proportion of
controls successfully evaluated:

Coverage = (PASS + FAIL) / Total Controls * 100

ERROR results are not classified as compliant.

Compliance is undefined when no controls can be
successfully evaluated.

## 4. Remediation Metrics

Remediation effectiveness is calculated for APPLY
operations with at least one attempted remediation:

Effectiveness = Remediated / Attempted * 100

Compliance improvement is expressed in percentage
points:

Improvement = Final Compliance - Initial Compliance

CHECK operations do not count as successful
remediations.

## 5. Report Generation Workflow

```mermaid
flowchart TD
    A[Structured Results] --> B[Calculate Metrics]
    B --> C[Build Report Data]
    C --> D[JSON Serialization]
    C --> E[Jinja2 HTML Rendering]
    D --> F[Secure File Publication]
    E --> F
    F --> G[Generate SHA-256 Checksum]
    G --> H[Verify Integrity]
    H --> I[Return Report Paths]
```

## 6. Command-Line Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Successful operation with compliant final results |
| 1 | One or more evaluated controls remain non-compliant |
| 2 | Evaluation, execution, or configuration error |
| 130 | Interrupted remediation operation |

A successful CHECK operation may return exit code 1
when the original security deviations remain present.

