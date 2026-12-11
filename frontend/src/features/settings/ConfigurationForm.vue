<script setup lang="ts">
import type { EditableConfig } from '@/generated/contracts'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Checkbox } from '@/components/ui/checkbox'
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from '@/components/ui/select'
import CheckerSettings from './CheckerSettings.vue'
const model = defineModel<EditableConfig>({ required: true })
function hostRuntime(value: boolean | 'indeterminate') {
  model.value.host_runtime = value ? { uv: '/usr/local/bin/uv', python_runtime: 'uv', system_python: '/usr/bin/python3', work_dir: '/var/lib/hydra-core/farm-host' } : null
}
</script>
<template>
  <div class="space-y-4">
    <fieldset class="space-y-2 rounded-md border p-4"><legend class="px-1 font-medium">Traffic history</legend><Label for="settings-history-limit">Saved traffic per service (MiB)</Label><Input id="settings-history-limit" type="number" min="1" max="1024" step="1" required :model-value="model.traffic_history_per_service_mib??128" @update:model-value="model.traffic_history_per_service_mib=Number($event)" /><Label for="settings-compression-level">Zstandard compression level (1–19)</Label><Input id="settings-compression-level" type="number" min="1" max="19" step="1" required :model-value="model.traffic_history_compression_level??1" @update:model-value="model.traffic_history_compression_level=Number($event)" /><p class="text-sm text-muted-foreground">Default level 1 favors speed; higher levels use more CPU to reduce storage. The level applies live to new traffic archives, farm logs, and submitter diagnostics. Existing gzip records remain readable. Oldest traffic streams rotate within their own service. Completed streams retain up to 64 KiB per direction for 24 hours.</p></fieldset>

    <div><Label for="settings-pattern">Flag regex</Label><Input id="settings-pattern" :model-value="model.flag_pattern || ''" @update:model-value="model.flag_pattern = String($event) || null" maxlength="4096" placeholder="[A-Z0-9]{31}=" /><p class="text-sm text-muted-foreground">Default ForcAD format: 31 uppercase letters or digits followed by =. Clear the field to disable flag matching.</p></div>
    <div class="flex items-center gap-2"><Checkbox id="settings-auto-submit" :model-value="model.auto_submit_captured" @update:model-value="model.auto_submit_captured = $event === true" /><Label for="settings-auto-submit">Automatically submit captured flags</Label></div>
    <CheckerSettings v-model="model.checker" />
    <fieldset class="space-y-3 rounded-md border p-4">
      <legend class="px-1 font-medium">Exploit execution</legend>
      <div class="flex items-center gap-2"><Checkbox id="settings-host" :model-value="!!model.host_runtime" @update:model-value="hostRuntime" /><Label for="settings-host">Run exploits as host child processes</Label></div>
      <p class="text-sm text-muted-foreground">Uploaded code runs with Core's host permissions. Use trusted competition code.</p>
      <template v-if="model.host_runtime">
        <Label for="settings-host-uv">uv executable</Label><Input id="settings-host-uv" v-model="model.host_runtime.uv" required />
        <Label for="settings-python-runtime">Python launcher</Label><Select :model-value="model.host_runtime.python_runtime" @update:model-value="model.host_runtime.python_runtime = $event === 'system' ? 'system' : 'uv'"><SelectTrigger id="settings-python-runtime"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="uv">uv (resolves dependencies per run)</SelectItem><SelectItem value="system">System python (uses pre-installed packages)</SelectItem></SelectContent></Select>
        <Label for="settings-system-python">System python executable</Label><Input id="settings-system-python" v-model="model.host_runtime.system_python" required />
        <Label for="settings-host-work">Host working directory</Label><Input id="settings-host-work" v-model="model.host_runtime.work_dir" required />
        <p class="text-sm text-muted-foreground">With the system launcher, listed Python packages are installed once by Core into a private directory under the working directory (needs pip) and reused by later runs.</p>
      </template>
    </fieldset>
  </div>
</template>
