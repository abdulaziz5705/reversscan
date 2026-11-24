"""
AI triage layer (L3).

The contract, in one sentence: the AI never creates a finding, never changes a
severity and never sees the application's data. It receives rule-confirmed
evidence and returns an assessment stored *alongside* that evidence.

Everything the report says is true comes from the deterministic engines in
`apkaudit.engines`. This package annotates those findings — with a verdict on
whether the rule was right, an exploitability and impact reading, and a
remediation — and the report renders correctly with the whole layer switched off.
"""
