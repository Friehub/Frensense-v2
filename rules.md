---
url: https://frensense.friehub.cloud/rules.md
description: >-
  Every built-in taint rule and check rule that ships with Frensense, grouped by
  language.
---

# Built-in rules

Frensense ships a fixed catalogue of built-in rules, each with a stable id and
a CWE number. Pick a language to see the taint rules it can exercise, the
sinks, sources and sanitizers the default pack knows for it, and the
cross-language check rules.

The card below is generated from `frensense capabilities --json` by
`docs-site/scripts/sync_rules_card.py` and refreshed automatically when the
engine or default pack changes. Run `frensense explain <rule-id>` for the
explanation and fix advice of one rule.

A rule existing does not mean it works on every framework. Detection depends
on the engine knowing the framework's sources and sinks, which is what
[bundles](/bundles) add.
