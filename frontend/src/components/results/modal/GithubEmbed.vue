<template>
  <!-- Local-only: no third-party embed script is loaded (emgithub.com would receive the file URL) -->
  <div class="placeholder-code">
    {{ location }}
  </div>
</template>

<script>
export default {
  name: "GithubEmbed",
  props: {
    asset: null,
  },
  computed: {
    location() {
      const occurrences = this.asset?.evidence?.occurrences || [];
      return occurrences.map((o) => `${o.location}:${o.line}`).join(", ");
    },
  },
};
</script>

<style scoped>
.placeholder-code {
  padding: 70px 0px;
  display: flex;
  justify-content: center;
  background-color: var(--cds-ui-background);
  border: 1px solid gray;
  border-radius: 5px;
  margin-top: 14px;
}
</style>

<style>
/* Makes the 4th line (the actual detection) of the code snippet yellow */
.code-area pre code table tbody tr:nth-child(5) {
  background-color: rgba(255, 255, 0, 0.22);
}
</style>
