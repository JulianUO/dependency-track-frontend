<template>
  <div>
    <div v-if="loading" role="status">{{ $t('message.loading') }}</div>
    <b-alert v-else-if="failed" variant="danger" :model-value="true">
      {{ $t('message.attack_paths_load_failed') }}
    </b-alert>
    <template v-else>
      <p class="text-muted">
        {{
          $t('message.attack_paths_explanation', {
            analyzed: result.analyzed_finding_count,
            unanalyzed: result.unanalyzed_finding_count,
          })
        }}
      </p>

      <h5>{{ $t('message.attack_chains') }}</h5>
      <p v-if="!result.chains.length">{{ $t('message.no_attack_chains') }}</p>
      <template v-else>
        <p v-if="result.chains.length >= MAX_CHAINS" class="text-muted">
          {{ $t('message.attack_chains_truncated', { count: MAX_CHAINS }) }}
        </p>
        <div
          class="btn-group mb-3"
          role="group"
          :aria-label="$t('message.severity')"
        >
          <b-button
            v-for="option in filterOptions"
            :key="option.label"
            size="sm"
            :variant="severity === option.value ? 'primary' : 'outline-primary'"
            :aria-pressed="severity === option.value"
            @click="severity = option.value"
            >{{ option.label }} ({{ option.count }})</b-button
          >
        </div>

        <b-card
          v-for="(chain, chainIndex) in visibleChains"
          :key="chainKey(chain)"
          class="mb-3 attack-chain"
          no-body
        >
          <b-card-header
            :id="`chain-${chainIndex}-header`"
            class="d-flex align-items-center gap-2"
          >
            <span
              class="badge"
              :class="`severity-${chain.combined_severity.toLowerCase()}-bg`"
              >{{
                $t(`severity.${chain.combined_severity.toLowerCase()}`)
              }}</span
            >
            <span>{{
              $t('message.attack_chain_steps', { count: chain.steps.length })
            }}</span>
            <span
              v-if="chain.requires_user_interaction"
              class="badge text-bg-secondary"
              >{{ $t('message.requires_user_interaction') }}</span
            >
            <span
              v-for="condition in chain.conditions"
              :key="condition"
              class="badge text-bg-warning"
              >{{ conditionName(condition) }}</span
            >
          </b-card-header>
          <b-card-body>
            <p v-if="chain.conditions.length" class="text-muted">
              {{ $t('message.attack_chain_conditional') }}
            </p>
            <ol class="d-flex flex-wrap align-items-stretch gap-2 p-0 m-0">
              <li
                v-for="(step, stepIndex) in chain.steps"
                :key="stepIndex"
                class="d-flex align-items-center gap-2"
              >
                <i
                  v-if="stepIndex > 0"
                  class="fa fa-arrow-right text-muted"
                  aria-hidden="true"
                ></i>
                <div class="border rounded p-2 h-100 attack-step">
                  <div class="text-muted font-xs mb-1">
                    {{ $t('message.attack_step', { number: stepIndex + 1 }) }}
                  </div>
                  <attack-path-finding :finding="step.finding" />
                  <dl class="font-xs mt-2 mb-0">
                    <dt>{{ $t('message.attacker_needs') }}</dt>
                    <dd class="mb-1">{{ capabilityNames(step.requires) }}</dd>
                    <dt>{{ $t('message.attacker_gains') }}</dt>
                    <dd class="mb-0">{{ capabilityNames(step.grants) }}</dd>
                  </dl>
                </div>
              </li>
            </ol>
          </b-card-body>
          <b-card-footer>
            <i class="fa fa-scissors me-1" aria-hidden="true"></i>
            {{
              $t('message.attack_chain_break', {
                count: breakStep(chain).candidate_count,
                number: chain.break_step_index + 1,
              })
            }}
            <b-button
              variant="link"
              class="ms-2 p-0 align-baseline"
              :aria-expanded="expandedChain === chainKey(chain)"
              :aria-controls="`chain-${chainIndex}-findings`"
              :aria-describedby="`chain-${chainIndex}-header`"
              @click="toggle(chain)"
              >{{
                expandedChain === chainKey(chain)
                  ? $t('message.hide_findings')
                  : $t('message.show_findings')
              }}</b-button
            >
            <ul
              v-show="expandedChain === chainKey(chain)"
              :id="`chain-${chainIndex}-findings`"
              class="list-unstyled d-flex flex-wrap gap-3 mt-2 mb-0"
            >
              <li
                v-for="finding in breakStep(chain).candidates"
                :key="`${finding.component_uuid}-${finding.vulnerability_uuid}`"
              >
                <attack-path-finding :finding="finding" />
              </li>
            </ul>
            <div
              v-if="
                expandedChain === chainKey(chain) &&
                breakStep(chain).candidate_count >
                  breakStep(chain).candidates.length
              "
              class="text-muted mt-2"
            >
              {{
                $t('message.showing_findings_of', {
                  shown: breakStep(chain).candidates.length,
                  count: breakStep(chain).candidate_count,
                })
              }}
            </div>
          </b-card-footer>
        </b-card>
      </template>

      <h5 class="mt-4">{{ $t('message.attack_vectors') }}</h5>
      <p v-if="!result.attack_vectors.length">
        {{ $t('message.no_attack_vectors') }}
      </p>
      <template v-else>
        <p class="text-muted">{{ $t('message.attack_vectors_explanation') }}</p>
        <details
          v-for="vector in result.attack_vectors"
          :key="vector.capec_id"
          class="border rounded p-2 mb-2"
        >
          <summary>
            <span class="fw-bold"
              >CAPEC-{{ vector.capec_id }}: {{ vector.name }}</span
            >
            <span class="text-muted ms-2">
              <template v-if="vector.likelihood">
                {{ $t('message.likelihood') }}: {{ vector.likelihood }} ·
              </template>
              {{
                $t('message.attack_vector_findings', {
                  count: vector.finding_count,
                })
              }}
              · {{ vector.cwe_ids.map((id) => `CWE-${id}`).join(', ') }}
            </span>
          </summary>
          <p class="mt-2">{{ vector.description }}</p>
          <template v-if="vector.prerequisites.length">
            <h6>{{ $t('message.prerequisites') }}</h6>
            <ul>
              <li v-for="text in vector.prerequisites" :key="text">
                {{ text }}
              </li>
            </ul>
          </template>
          <template v-if="vector.mitigations.length">
            <h6>{{ $t('message.mitigations') }}</h6>
            <ul>
              <li v-for="text in vector.mitigations" :key="text">
                {{ text }}
              </li>
            </ul>
          </template>
          <a
            :href="capecUrl(vector.capec_id)"
            target="_blank"
            rel="noopener noreferrer"
            class="me-3"
            >CAPEC-{{ vector.capec_id }}</a
          >
          <a
            v-for="technique in vector.attack_technique_ids"
            :key="technique"
            :href="attackTechniqueUrl(technique)"
            target="_blank"
            rel="noopener noreferrer"
            class="me-3"
            >ATT&amp;CK {{ technique }}</a
          >
        </details>
      </template>
    </template>
  </div>
</template>

<script setup>
import axios from 'axios';
import { computed, onBeforeUnmount, ref, shallowRef } from 'vue';
import { useI18n } from 'vue-i18n';
import api from '@/shared/api.json';
import AttackPathFinding from './AttackPathFinding.vue';
import {
  attackTechniqueUrl,
  capecUrl,
  countBySeverity,
  filterChains,
  SEVERITIES,
} from './attackPaths';

// The API returns no more than this.
const MAX_CHAINS = 50;

const props = defineProps({
  uuid: { type: String, required: true },
});

const { t } = useI18n();
const result = shallowRef(null);
const loading = ref(true);
const failed = ref(false);
const severity = ref(null);
const expandedChain = ref(null);
const controller = new AbortController();

const visibleChains = computed(() =>
  filterChains(result.value.chains, severity.value),
);
const filterOptions = computed(() => {
  const counts = countBySeverity(result.value.chains);
  return [
    {
      value: null,
      label: t('message.all'),
      count: result.value.chains.length,
    },
    ...SEVERITIES.map((value) => ({
      value,
      label: t(`severity.${value.toLowerCase()}`),
      count: counts[value],
    })),
  ];
});

function chainKey(chain) {
  return chain.steps
    .map(
      (step) =>
        `${step.finding.component_uuid}:${step.finding.vulnerability_uuid}`,
    )
    .join('>');
}

function breakStep(chain) {
  return chain.steps[chain.break_step_index];
}

function toggle(chain) {
  const key = chainKey(chain);
  expandedChain.value = expandedChain.value === key ? null : key;
}

const CAPABILITY_LABELS = {
  INTERNAL_NETWORK: () => t('message.capability_internal_network'),
  USER_ACCESS: () => t('message.capability_user_access'),
  ADMIN_ACCESS: () => t('message.capability_admin_access'),
  CODE_EXECUTION: () => t('message.capability_code_execution'),
};

const CONDITION_LABELS = {
  SPECIFIC_CONDITIONS: () => t('message.condition_specific_conditions'),
  OPTIONAL_DEPENDENCY: () => t('message.condition_optional_dependency'),
};

function conditionName(condition) {
  return CONDITION_LABELS[condition]();
}

function capabilityNames(capabilities) {
  return capabilities.length
    ? capabilities.map((name) => CAPABILITY_LABELS[name]()).join(', ')
    : t('message.capability_none');
}

async function load() {
  try {
    const response = await axios.get(
      `${api.BASE_URL}/${api.URL_PROJECTS}/${props.uuid}/attack-paths`,
      { signal: controller.signal },
    );
    result.value = response.data;
  } catch (error) {
    if (axios.isCancel(error)) {
      return;
    }
    console.error(error);
    failed.value = true;
  }
  loading.value = false;
}

onBeforeUnmount(() => controller.abort());
load();
</script>

<style scoped>
.attack-chain ol {
  list-style: none;
}
.attack-step {
  width: 17rem;
}
</style>
