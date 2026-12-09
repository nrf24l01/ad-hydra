<script setup lang="ts">
import { ref } from 'vue'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import {
  destinationDraft,
  destinationToInput,
  validateDestinationInput,
  type DestinationInput,
  type DestinationView,
} from './contract'

const props = defineProps<{ destination?: DestinationView; busy: boolean }>()
const emit = defineEmits<{ save: [input: DestinationInput]; cancel: [] }>()

const form = ref<DestinationInput>(props.destination ? destinationToInput(props.destination) : destinationDraft())
const error = ref('')

const collectorId = () => (form.value.kind.kind === 'approved_collector' ? form.value.kind.collector_id : '')
const archiveId = () => (form.value.kind.kind === 'managed_archive' ? form.value.kind.archive_id : '')

function chooseKind(value: unknown) {
  if (value === 'managed_archive') {
    form.value.kind = { kind: 'managed_archive', archive_id: '' }
    form.value.credential_ref = undefined
  } else if (value === 'approved_collector') {
    form.value.kind = { kind: 'approved_collector', collector_id: '' }
  }
}

function setCollector(value: unknown) {
  if (typeof value === 'string') form.value.kind = { kind: 'approved_collector', collector_id: value }
}

function setArchive(value: unknown) {
  if (typeof value === 'string') form.value.kind = { kind: 'managed_archive', archive_id: value }
}

function submit() {
  error.value = validateDestinationInput(form.value)
  if (error.value) return
  const payload: DestinationInput = { ...form.value, name: form.value.name.trim() }
  if (payload.kind.kind === 'managed_archive') payload.credential_ref = undefined
  if (payload.credential_ref != null && payload.credential_ref.trim() === '') payload.credential_ref = undefined
  emit('save', payload)
}
</script>

<template>
  <form data-mirror-destination-form class="space-y-4" @submit.prevent="submit">
    <div class="space-y-2">
      <Label for="mirror-destination-name">Destination name</Label>
      <Input id="mirror-destination-name" v-model="form.name" maxlength="200" :disabled="busy" placeholder="e.g. Team diagnostic collector" />
    </div>

    <div class="space-y-2">
      <Label for="mirror-destination-kind">Destination kind</Label>
      <Select :model-value="form.kind.kind" :disabled="busy" @update:model-value="chooseKind">
        <SelectTrigger id="mirror-destination-kind"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="approved_collector">Approved diagnostic collector (identity)</SelectItem>
          <SelectItem value="managed_archive">Managed local archive (UUID)</SelectItem>
        </SelectContent>
      </Select>
    </div>

    <div v-if="form.kind.kind === 'approved_collector'" class="space-y-2">
      <Label for="mirror-destination-collector">Approved collector identity</Label>
      <Input id="mirror-destination-collector" :model-value="collectorId()" :disabled="busy" placeholder="e.g. lab-diagnostics" aria-describedby="mirror-destination-collector-help" @update:model-value="setCollector" />
      <p id="mirror-destination-collector-help" class="text-xs text-muted-foreground">
        An identity from the operator allowlist. Enter the identity only — never a host, path, UID or secret.
        Core binds the endpoint and peer-credential/UDS authentication; the UI cannot choose HMAC/TLS auth.
      </p>
    </div>

    <div v-else class="space-y-2">
      <Label for="mirror-destination-archive">Managed archive id</Label>
      <Input id="mirror-destination-archive" :model-value="archiveId()" :disabled="busy" placeholder="6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab" aria-describedby="mirror-destination-archive-help" @update:model-value="setArchive" />
      <p id="mirror-destination-archive-help" class="text-xs text-muted-foreground">
        A canonical lowercase UUID for a Core-managed archive, never a filesystem path. Only one enabled policy
        may target a given physical archive: choose another archive or merge the services into one policy so a
        hidden policy is not silently dropped. Core rejects a duplicate archive target.
      </p>
    </div>

    <div v-if="form.kind.kind === 'approved_collector'" class="space-y-2">
      <Label for="mirror-destination-credential">Credential reference (optional)</Label>
      <Input id="mirror-destination-credential" :model-value="form.credential_ref ?? ''" :disabled="busy" placeholder="env:HYDRA_MIRROR_COLLECTOR" aria-describedby="mirror-destination-credential-help" @update:model-value="value => form.credential_ref = typeof value === 'string' ? value : undefined" />
      <p id="mirror-destination-credential-help" class="text-xs text-muted-foreground">
        A lookup reference such as <span class="font-mono">env:NAME</span>, never key material. Never enter a password, token, private key or <span class="font-mono">NAME=value</span>.
      </p>
    </div>

    <div class="flex items-center gap-2">
      <Checkbox id="mirror-destination-enabled" v-model="form.enabled" :disabled="busy" />
      <Label for="mirror-destination-enabled">Enable destination (policies can target it)</Label>
    </div>

    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <div class="flex gap-2">
      <Button type="submit" :disabled="busy">{{ busy ? 'Saving…' : 'Save destination' }}</Button>
      <Button type="button" variant="outline" :disabled="busy" @click="emit('cancel')">Cancel</Button>
    </div>
  </form>
</template>
