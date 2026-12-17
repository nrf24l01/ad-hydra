<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, toRaw } from 'vue'
import type { SettingsView, EditableConfig } from '@/generated/contracts'
import { api, errorMessage } from '@/shared/api/client'
import ConfigurationForm from './ConfigurationForm.vue'
import DataTable from '@/components/DataTable.vue'
import { yesNoLabel, onOffLabel } from '@/shared/labels'
import { storageUsedMib } from './storageSummary'
import { Button } from '@/components/ui/button'
import { Alert, AlertDescription } from '@/components/ui/alert'
const settings = ref<SettingsView>()
const draft = ref<EditableConfig>()
/** Another operator saved while this page holds a draft: Save is blocked. */
const staleDraft = ref(false)
const saving = ref(false), notice = ref('')
const loading = ref(false), exporting = ref(false), error = ref('')
let timer:ReturnType<typeof setInterval>|undefined
let disposed=false
async function checkHistory(){
 // Compression applies synchronously on save, so the periodic re-check exists only
 // to pick up out-of-band changes; there is no data-plane acknowledgement to wait for.
 if(disposed||saving.value||loading.value)return
 try{
   const current=await api<SettingsView>('/system/settings')
   if(disposed||saving.value)return
   if(current.saved_revision!==settings.value?.saved_revision){
     // Someone else saved while this page holds a draft: refreshing the view
     // would let Save send the new revision with the stale draft (a silent
     // revert of their change). Freeze and demand an explicit reload.
     staleDraft.value=true
     return
   }
   settings.value=current
 }catch(e){if(!disposed)error.value=errorMessage(e)}
}
const rows = computed(() => settings.value ? [
  { key:'Applied farm log zstd level in Core',value:String(settings.value.core_compression_level_applied) },
  { key: 'Space for saved traffic', value: `${storageUsedMib(settings.value.traffic_storage_used_bytes)} of ${settings.value.editable_config.traffic_storage_mib??1024} MiB used` },
  { key: 'Flag format', value: settings.value.flag_pattern || 'Not configured' },
  { key: 'Automatic captured submission', value: onOffLabel(settings.value.automatic_submission) },
  { key: 'Checker', value: settings.value.checker_adapter || 'Not configured' },
  { key: 'Checker batch size', value: String(settings.value.checker_batch_size) },
  { key: 'Exploit host execution configured', value: yesNoLabel(settings.value.host_runtime_configured) },
  { key: 'Worker concurrency', value: String(settings.value.worker_concurrency) },
  { key: 'Worker networks', value: settings.value.supported_worker_networks.join(', ') },
  { key: 'Access token lifetime', value: `${settings.value.access_lifetime_seconds} seconds` },
  { key: 'Absolute refresh lifetime', value: `${settings.value.refresh_absolute_lifetime_seconds} seconds` },
] : [])
async function load() {
  loading.value = true; error.value = ''
  try { settings.value = await api<SettingsView>('/system/settings'); draft.value = structuredClone(toRaw(settings.value.editable_config)); staleDraft.value=false }
  catch (e) { error.value = errorMessage(e) }
  finally { loading.value = false }
}
async function save() {
  if (!settings.value?.saved_revision || !draft.value || staleDraft.value) return
  saving.value = true; error.value = ''; notice.value = ''
  try {
    settings.value = await api<SettingsView>('/system/settings', 'PUT', {saved_revision: settings.value.saved_revision, editable_config: draft.value})
    draft.value = structuredClone(toRaw(settings.value.editable_config))
    notice.value = 'Saved to the configuration file. Traffic retention and zstd level apply live.' + (settings.value.restart_required?' Restart Core to apply other changes.':'')
  } catch (cause) { error.value = errorMessage(cause) }
  finally { saving.value = false }
}
async function exportConfig() {
  exporting.value = true; error.value = ''
  try {
    const value = await api('/config/export')
    const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a'); link.href = url; link.download = 'hydra-config.json'; link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  } catch (e) { error.value = errorMessage(e) }
  finally { exporting.value = false }
}
onMounted(()=>{void load();timer=setInterval(()=>{void checkHistory()},5000)})
onUnmounted(()=>{disposed=true;clearInterval(timer)})
</script>
<template>
  <section class="space-y-4">
    <h1 class="text-2xl font-semibold">Settings</h1>
    <p class="text-sm text-muted-foreground">Saved traffic is stored zstd-compressed. The only limit is the total space for saved traffic (default 1024 MiB): when it is reached, the oldest traffic is deleted first, and a flagged stream keeps its first and last 512 KiB until everything else is gone.</p>
    <p class="text-muted-foreground">Current installation settings. Checker credentials and signing keys stay on the server. Traffic retention and zstd compression apply live. Other operator configuration changes take effect after Core restart.</p>
    <Alert v-if="error" variant="destructive"><AlertDescription>{{ error }}</AlertDescription></Alert>
    <p v-if="loading" role="status">Loading settings…</p>
    <p v-if="notice" role="status">{{notice}}</p>
    <p v-if="settings?.restart_required" role="status" class="font-medium">Saved configuration is pending a Core restart.</p>
    <p v-if="staleDraft" role="alert" class="text-sm text-destructive" data-testid="settings-stale">Settings were changed by someone else. Refresh to load their version; your unsaved changes were kept.</p>
    <p v-if="settings?.readonly_reason" role="status">{{settings.readonly_reason}}</p>
    <form v-if="settings && draft" id="settings-form" class="space-y-4" @submit.prevent="save">
      <fieldset :disabled="saving || staleDraft || !settings.configuration_editable" class="space-y-4"><ConfigurationForm :key="settings.saved_revision || 'readonly'" v-model="draft" :used-bytes="settings.traffic_storage_used_bytes" /><Button type="submit">{{saving ? 'Saving…' : 'Save settings'}}</Button></fieldset>
    </form>
    <h2 v-if="settings" class="text-lg font-semibold">Running configuration</h2>
    <DataTable v-if="settings" :columns="[{key:'key',label:'Setting'},{key:'value',label:'Value'}]" :rows="rows" />
    <div class="flex flex-wrap gap-2"><Button variant="outline" :disabled="loading" @click="load">Refresh</Button><Button :disabled="exporting" @click="exportConfig">{{ exporting ? 'Exporting…' : 'Export service and filter configuration' }}</Button></div>
  </section>
</template>
