<!-- A page below /api with a remote form: its rendered action names the remote function. -->
<script lang="ts">
// biome-ignore lint/correctness/noUnusedImports: used by the form below, which Biome does not read
import { save } from "./notes.remote";
</script>

<form {...save}>
  <input {...save.fields.note.as("text")} />
  <button>Save</button>
</form>
