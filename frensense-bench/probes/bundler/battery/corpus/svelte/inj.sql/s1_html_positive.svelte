<!-- [frensense]
<!-- cwe: CWE-79
<!-- class: inj.sql
<!-- severity: high
<!-- observation: tainted value reaches an unsafe call
<!-- impact: attacker controls the operation
<!-- improvement: validate or use the safe API
<!-- purpose: knowledge
<!-- shape: direct
<!-- source: synthetic: battery demo family
<script>
 export let data;
</script>
{@html data.userInput}
