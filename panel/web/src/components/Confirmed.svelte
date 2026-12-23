<script>
  // Felder „Dein Panel-Passwort“ und – wenn eingerichtet – „2FA-Code“ für Aktionen, die beides verlangen.
  // creds: { current, code }; ready() sagt, ob beides ausgefüllt ist.
  import { session } from '../lib/state.svelte.js';
  let { creds = $bindable(), id = 'cr' } = $props();
</script>

<script module>
  import { session as s } from '../lib/state.svelte.js';
  export const ready = (c) => !!c.current && (!s.user?.totp_enabled || c.code.replaceAll(' ', '').length >= 6);
  export const noCreds = () => ({ current: '', code: '' });
</script>

<div class="grid cols-2">
  <div class="field"><label for="{id}-c">Dein Panel-Passwort</label><input id="{id}-c" type="password" class="input" bind:value={creds.current} autocomplete="current-password" /></div>
  {#if session.user?.totp_enabled}<div class="field"><label for="{id}-t">2FA-Code</label><input id="{id}-t" class="input mono" bind:value={creds.code} inputmode="numeric" autocomplete="one-time-code" placeholder="123456" /></div>{/if}
</div>
