<script setup lang="ts">
import type { FlagView } from '@/generated/contracts'
import { flagStateLabel } from './flagStates'
import { flagCategoryLabel, triageLabel } from '@/shared/labels'
import DataTable from '@/components/DataTable.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { date } from '@/shared/format'
defineProps<{ flags: FlagView[]; serviceNames: Record<string,string>; busy: boolean }>()
const emit = defineEmits<{ submit: [flag: FlagView]; triage: [flag: FlagView, resolution: string] }>()
/** The target id typed for the `captured` triage of one row, keyed by flag id. */
const triageTargets = defineModel<Record<string, string>>("triageTargets", { required: true })
const triageTargetFor = (id: string) => triageTargets.value[id] ?? ''

const columns = [{ key: 'service_id', label: 'Service' }, { key: 'state', label: 'Sending' }, { key: 'category', label: 'Source' }, { key: 'value', label: 'Flag' }, { key: 'target_id', label: 'Target' }, { key: 'run_id', label: 'Run' }, { key: 'initiated_by', label: 'Found by' }, { key: 'created_at', label: 'Found at' }, { key: 'actions', label: 'Actions' }]
</script>
<template>
  <section class="space-y-3"><h2 class="text-lg font-semibold">Flags</h2>
    <DataTable :columns="columns" :rows="flags">
      <template #cell-service_id="{ row }">{{serviceNames[row.service_id??'']??row.service_id??'Unspecified'}}</template>
      <template #cell-state="{ row }"><span>{{flagStateLabel(row.state)}}</span><span v-if="flagStateLabel(row.state)!==row.state" class="block text-xs text-muted-foreground">{{row.state}}</span></template>
      <template #cell-category="{ row }">{{flagCategoryLabel(row.category)}}</template>
      <template #cell-value="{ row }"><span class="whitespace-pre-wrap break-all font-mono">{{row.value}}</span></template>
      <template #cell-created_at="{ row }">{{ date(row.created_at) }}</template>
      <template #cell-actions="{ row }">
        <Button v-if="row.category === 'captured' && row.triage !== 'own_exposed'" variant="outline" :disabled="busy" @click="emit('submit', row)">{{row.state==='failed'?'Resubmit':'Send now'}}</Button>
        <div v-else-if="row.category === 'unknown' && !row.triage" class="flex flex-wrap items-center gap-2">
          <template v-for="resolution in ['dismissed', 'captured']" :key="resolution">
            <Input v-if="resolution === 'captured'" :model-value="triageTargetFor(row.id)" aria-label="Target ID for this triage" placeholder="target ID" class="h-8 w-40 font-mono text-xs" @update:model-value="value => triageTargets[row.id] = String(value)" />
            <Button variant="outline" :disabled="busy || (resolution === 'captured' && !triageTargetFor(row.id))" @click="emit('triage', row, resolution)">{{ triageLabel(resolution) }}</Button>
          </template>
        </div>
        <span v-else>{{ triageLabel(row.triage) || 'Defensive finding' }}</span>
      </template>
    </DataTable>
  </section>
</template>
