<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import NativeSetupView from '@/components/auth/NativeSetupView.vue'
import PinLockOverlay from '@/components/auth/PinLockOverlay.vue'
import PinSetupModal from '@/components/auth/PinSetupModal.vue'
import RecoveryBootstrapView from '@/components/auth/RecoveryBootstrapView.vue'
import RecoveryUnlockView from '@/components/auth/RecoveryUnlockView.vue'
import VaultIcon from '@/components/common/VaultIcon.vue'
import FloatingToast from '@/components/common/FloatingToast.vue'
import FloatingAddButton from '@/components/layout/FloatingAddButton.vue'
import VaultHeader from '@/components/layout/VaultHeader.vue'
import ChangePinSheet from '@/components/sheets/ChangePinSheet.vue'
import ConflictResolutionSheet from '@/components/sheets/ConflictResolutionSheet.vue'
import CredentialFormSheet from '@/components/sheets/CredentialFormSheet.vue'
import DeleteConfirmSheet from '@/components/sheets/DeleteConfirmSheet.vue'
import EditIdentitySheet from '@/components/sheets/EditIdentitySheet.vue'
import HistorySheet from '@/components/sheets/HistorySheet.vue'
import EmptyVaultState from '@/components/vault/EmptyVaultState.vue'
import IdentityGroupList from '@/components/vault/IdentityGroupList.vue'
import SearchBar from '@/components/vault/SearchBar.vue'
import { useAutoLock } from '@/composables/useAutoLock'
import type { PinItem } from '@/services/crypto'
import type { ApplicationEntity } from '@/services/sync/syncEngine'
import { useSessionStore } from '@/stores/session'
import { useThemeStore } from '@/stores/theme'
import { useToastStore } from '@/stores/toast'
import { useVaultStore, type HydratedGroup } from '@/stores/vault'

const session = useSessionStore()
const vault = useVaultStore()
const theme = useThemeStore()
const toast = useToastStore()

function handleAndroidBack(): boolean {
  if (deleteTarget.value) {
    deleteTarget.value = null
    return true
  }
  if (showConflictSheet.value) {
    showConflictSheet.value = false
    return true
  }
  if (showChangePinSheet.value) {
    showChangePinSheet.value = false
    return true
  }
  if (showPinSetupInSession.value) {
    showPinSetupInSession.value = false
    return true
  }
  if (showHistorySheet.value) {
    showHistorySheet.value = false
    return true
  }
  if (showEditIdentitySheet.value) {
    showEditIdentitySheet.value = false
    return true
  }
  if (showCredentialSheet.value) {
    showCredentialSheet.value = false
    return true
  }
  if (reorderMode.value) {
    reorderMode.value = false
    return true
  }
  if (editMode.value) {
    editMode.value = false
    return true
  }
  return false
}

useAutoLock(handleAndroidBack)

const editMode = ref(false)
const reorderMode = ref(false)

const showCredentialSheet = ref(false)
const credentialInitialIdentity = ref('')
const editingApp = ref<ApplicationEntity | null>(null)

const showEditIdentitySheet = ref(false)
const editingGroup = ref<HydratedGroup | null>(null)

const showHistorySheet = ref(false)
const showChangePinSheet = ref(false)
const showPinSetupInSession = ref(false)
const showConflictSheet = ref(false)
const biometricPromptDismissed = ref(false)

const deleteTarget = ref<
  | { kind: 'app'; app: ApplicationEntity }
  | { kind: 'group'; group: HydratedGroup }
  | { kind: 'history' }
  | null
>(null)

const existingIdentities = computed(() => vault.activeGroupsSorted.map((g) => g.identity))
const hasAnyGroups = computed(() => vault.hydratedGroups.length > 0)
const hasConflictsOrDupes = computed(
  () => vault.conflicts.length > 0 || vault.duplicateGroupSets.length > 0,
)

const deleteDialogProps = computed(() => {
  const t = deleteTarget.value
  if (!t) return null
  if (t.kind === 'app') {
    return {
      title: `Delete ${t.app.appName}?`,
      description: 'This permanently removes this application credential and all its PINs.',
      confirmLabel: 'Delete Application',
    }
  }
  if (t.kind === 'group') {
    const count = t.group.apps.length
    return {
      title: `Delete ${t.group.identity}?`,
      description: `This permanently deletes this group and ${count} ${count === 1 ? 'application' : 'applications'} inside it.`,
      confirmLabel: 'Delete Group',
    }
  }
  return {
    title: 'Clear Change History?',
    description: 'This permanently deletes all recent change history entries across synced devices.',
    confirmLabel: 'Clear History',
  }
})

function toggleEditMode(): void {
  editMode.value = !editMode.value
  if (!editMode.value) {
    reorderMode.value = false
  }
}

function openAddCredential(preselectedIdentity = ''): void {
  editingApp.value = null
  credentialInitialIdentity.value = preselectedIdentity
  showCredentialSheet.value = true
}

function openEditCredential(app: ApplicationEntity, identity: string): void {
  editingApp.value = app
  credentialInitialIdentity.value = identity
  showCredentialSheet.value = true
}

function openEditIdentity(group: HydratedGroup): void {
  editingGroup.value = group
  showEditIdentitySheet.value = true
}

function openPinAction(): void {
  if (session.hasActivePinWrapper) {
    showChangePinSheet.value = true
  } else {
    showPinSetupInSession.value = true
  }
}

async function handleSaveCredential(payload: {
  editingAppId?: string
  identity: string
  appName: string
  password: string
  pins: PinItem[]
}): Promise<void> {
  const ok = await vault.saveCredential(payload)
  if (ok) {
    showCredentialSheet.value = false
    editingApp.value = null
    toast.show(payload.editingAppId ? 'Updated' : 'Saved')
  } else if (vault.conflicts.length > 0) {
    showCredentialSheet.value = false
    showConflictSheet.value = true
  }
}

async function handleSaveIdentity(newIdentity: string): Promise<void> {
  if (!editingGroup.value) return
  const ok = await vault.renameGroup(editingGroup.value.id, newIdentity)
  if (ok) {
    showEditIdentitySheet.value = false
    editingGroup.value = null
    toast.show('Updated')
  } else if (vault.conflicts.length > 0) {
    showEditIdentitySheet.value = false
    showConflictSheet.value = true
  }
}

async function handleConfirmDelete(): Promise<void> {
  const t = deleteTarget.value
  if (!t) return
  let ok = false
  if (t.kind === 'app') {
    ok = await vault.deleteApplication(t.app.id)
    if (ok) showCredentialSheet.value = false
  } else if (t.kind === 'group') {
    ok = await vault.deleteGroup(t.group.id)
  } else {
    ok = await vault.clearHistory()
  }
  deleteTarget.value = null
  if (ok) {
    toast.show(t.kind === 'history' ? 'Cleared' : 'Deleted')
  } else if (vault.conflicts.length > 0) {
    showConflictSheet.value = true
  }
}

async function handleReorder(orderedIds: string[]): Promise<void> {
  const ok = await vault.reorderGroups(orderedIds)
  if (!ok && vault.conflicts.length > 0) {
    showConflictSheet.value = true
  }
}

async function handleEnablePasskey(): Promise<void> {
  const ok = await session.enrollPasskey('Vault Passkey')
  if (ok) {
    session.skipPasskeyOffer()
  }
}

async function handleToggleBiometric(): Promise<void> {
  if (session.biometricEnabled) {
    await session.disableBiometricUnlock()
  } else {
    await session.enableBiometricUnlock()
  }
}

async function handleLock(): Promise<void> {
  editMode.value = false
  reorderMode.value = false
  showCredentialSheet.value = false
  showEditIdentitySheet.value = false
  showHistorySheet.value = false
  showChangePinSheet.value = false
  showPinSetupInSession.value = false
  showConflictSheet.value = false
  deleteTarget.value = null
  await session.lockSession()
}

onMounted(() => {
  theme.init()
  void session.init()
})
</script>

<template>
  <!-- Loading State -->
  <div
    v-if="session.phase === 'loading'"
    class="min-h-screen bg-surface text-on-surface flex items-center justify-center"
  >
    <p class="text-body-md text-on-surface-variant">Loading Vault...</p>
  </div>

  <!-- First-Time Capacitor APK Onboarding (Offline Local vs Server Sync) -->
  <NativeSetupView v-else-if="session.phase === 'apk-setup'" />

  <!-- Bootstrap (First-Time Generated 256-bit Recovery Key) -->
  <RecoveryBootstrapView v-else-if="session.phase === 'bootstrap'" />

  <!-- Optional WebAuthn PRF Passkey Enrollment after Bootstrap -->
  <div
    v-else-if="session.phase === 'passkey-offer'"
    class="min-h-screen bg-surface text-on-surface flex flex-col"
  >
    <main class="max-w-[480px] w-full mx-auto flex-1 flex flex-col justify-center px-page-margin py-8 text-center">
      <VaultIcon name="passkey" :size="32" class="text-on-surface mb-4 mx-auto" />
      <h1 class="text-headline-md text-on-surface mb-2">Enable Passkey Unlock</h1>
      <p class="text-body-md text-on-surface-variant mb-6">
        Use your device passkey (WebAuthn PRF) for quick cold-start unlock. Your 256-bit Recovery Key remains your fallback.
      </p>
      <p v-if="session.errorMessage" class="text-label-sm text-error mb-4" role="alert">
        {{ session.errorMessage }}
      </p>
      <div class="flex flex-col gap-2.5">
        <button
          type="button"
          :disabled="session.busy"
          class="w-full h-12 rounded-[10px] bg-primary text-on-primary text-body-md font-medium hover:opacity-90 disabled:opacity-50"
          @click="handleEnablePasskey"
        >
          {{ session.busy ? 'Enabling...' : 'Enable Passkey Unlock' }}
        </button>
        <button
          type="button"
          class="w-full h-11 rounded-[10px] bg-secondary-container text-on-secondary-container text-body-md hover:bg-surface-container-high"
          @click="session.skipPasskeyOffer()"
        >
          Skip for now
        </button>
      </div>
    </main>
  </div>

  <!-- Cold-Start Unlock (Passkey PRF primary + Recovery Key fallback) -->
  <RecoveryUnlockView v-else-if="session.phase === 'recovery-unlock'" />

  <!-- First-Time / Session PIN Setup -->
  <PinSetupModal v-else-if="session.phase === 'pin-setup'" />

  <!-- In-Session PIN Lock Screen (covers Home entirely) -->
  <PinLockOverlay v-else-if="session.phase === 'pin-lock'" />

  <!-- Home: View Mode & Edit Mode -->
  <div v-else class="min-h-screen bg-surface text-on-surface">
    <main class="max-w-[480px] mx-auto min-h-screen px-page-margin pt-6 pb-28 flex flex-col">
      <VaultHeader
        :edit-mode="editMode"
        @toggle-edit="toggleEditMode"
        @open-history="showHistorySheet = true"
        @open-pin-action="openPinAction"
      />

      <!-- View Mode Search Bar -->
      <SearchBar
        v-if="!editMode && hasAnyGroups"
        v-model="vault.searchQuery"
        :matching-apps="vault.matchStats.matchingApps"
        :matching-groups="vault.matchStats.matchingGroups"
      />

      <!-- Edit Mode Toolbar: Reorder Groups, Biometric & Lock -->
      <div v-if="editMode" class="flex flex-wrap items-center gap-2 mb-6">
        <button
          type="button"
          class="inline-flex items-center gap-1.5 h-9 px-3 rounded-[8px] border text-label-md transition-colors"
          :class="
            reorderMode
              ? 'bg-primary text-on-primary border-primary'
              : 'bg-surface text-on-surface border-outline-variant hover:bg-surface-container-low'
          "
          @click="reorderMode = !reorderMode"
        >
          <VaultIcon name="swap_vert" :size="16" />
          {{ reorderMode ? 'Done Reordering' : 'Reorder Groups' }}
        </button>

        <button
          v-if="session.isNative && session.biometricAvailable"
          type="button"
          :disabled="session.busy"
          class="inline-flex items-center gap-1.5 h-9 px-3 rounded-[8px] border text-label-md transition-colors disabled:opacity-50"
          :class="
            session.biometricEnabled
              ? 'bg-primary text-on-primary border-primary'
              : 'bg-surface text-on-surface border-outline-variant hover:bg-surface-container-low'
          "
          @click="handleToggleBiometric"
        >
          <VaultIcon name="fingerprint" :size="16" />
          {{ session.biometricEnabled ? 'Biometric On' : 'Enable Biometric' }}
        </button>

        <button
          type="button"
          class="inline-flex items-center gap-1.5 h-9 px-3 rounded-[8px] border border-outline-variant text-label-md text-on-surface hover:bg-surface-container-low transition-colors"
          @click="handleLock"
        >
          <VaultIcon name="lock" :size="16" />
          Lock
        </button>
      </div>

      <!-- Optional One-Line Biometric Prompt (Capacitor Android APK) -->
      <div
        v-if="
          session.isNative &&
          session.biometricAvailable &&
          !session.biometricEnabled &&
          !biometricPromptDismissed &&
          !editMode
        "
        class="mb-4 rounded-[10px] bg-secondary-container text-on-secondary-container px-3.5 py-2 text-label-sm flex items-center justify-between gap-2"
      >
        <div class="flex items-center gap-2 min-w-0">
          <VaultIcon name="fingerprint" :size="16" />
          <span class="truncate">Enable fingerprint unlock</span>
        </div>
        <div class="flex items-center gap-1 shrink-0">
          <button
            type="button"
            :disabled="session.busy"
            class="px-2 py-1 font-medium text-on-surface underline disabled:opacity-50"
            @click="session.enableBiometricUnlock()"
          >
            Enable
          </button>
          <button
            type="button"
            aria-label="Dismiss fingerprint prompt"
            class="inline-flex items-center justify-center w-6 h-6 rounded-full text-on-surface-variant hover:bg-surface-container-high"
            @click="biometricPromptDismissed = true"
          >
            <VaultIcon name="close" :size="14" />
          </button>
        </div>
      </div>

      <!-- Offline / Pending Sync Outbox Banner (Capacitor APK offline-first) -->
      <div
        v-if="!session.isLocalOnlyMode && (!session.isOnline || vault.pendingOutboxCount > 0)"
        class="mb-4 rounded-[10px] bg-secondary-container text-on-secondary-container px-3.5 py-2 text-label-sm flex items-center justify-between gap-2"
        role="status"
      >
        <div class="flex items-center gap-2 min-w-0">
          <VaultIcon :name="!session.isOnline ? 'cloud_off' : 'cloud_sync'" :size="16" />
          <span class="truncate">
            {{
              !session.isOnline
                ? `Offline${vault.pendingOutboxCount > 0 ? ` · ${vault.pendingOutboxCount} pending` : ''}`
                : `${vault.pendingOutboxCount} pending sync`
            }}
          </span>
        </div>
        <button
          v-if="session.isOnline"
          type="button"
          class="underline shrink-0"
          @click="vault.fullSync()"
        >
          Sync
        </button>
      </div>

      <!-- Sync Error or Conflict Banner -->
      <div
        v-if="vault.syncError"
        class="mb-4 rounded-[10px] bg-error-container text-on-error-container px-3.5 py-2.5 text-label-sm flex items-center justify-between gap-2"
        role="alert"
      >
        <span>{{ vault.syncError }}</span>
        <button type="button" class="underline shrink-0" @click="vault.fullSync()">Retry</button>
      </div>

      <button
        v-if="hasConflictsOrDupes"
        type="button"
        class="mb-4 w-full rounded-[10px] bg-secondary-container text-on-secondary-container px-3.5 py-2.5 text-label-md flex items-center justify-between hover:bg-surface-container-high transition-colors"
        @click="showConflictSheet = true"
      >
        <span>Sync conflict or duplicate group needs attention</span>
        <VaultIcon name="chevron_right" :size="18" />
      </button>

      <!-- Empty State -->
      <EmptyVaultState
        v-if="!hasAnyGroups"
        @add-first="openAddCredential()"
      />

      <!-- No Search Matches -->
      <div
        v-else-if="vault.filteredGroups.length === 0"
        class="flex-1 flex items-center justify-center py-20 text-center"
      >
        <p class="text-body-md text-on-surface-variant">No matching credentials found</p>
      </div>

      <!-- 3-Level Credential List -->
      <IdentityGroupList
        v-else
        :groups="vault.filteredGroups"
        :edit-mode="editMode"
        :reorder-mode="reorderMode"
        :show-sync-toggle="session.isNative && !session.isLocalOnlyMode"
        :disabled-sync-group-ids="vault.disabledSyncGroupIds"
        @edit-identity="openEditIdentity"
        @delete-group="(group) => (deleteTarget = { kind: 'group', group })"
        @toggle-group-sync="(groupId) => vault.toggleGroupSync(groupId)"
        @add-app-to-group="(identity) => openAddCredential(identity)"
        @edit-app="openEditCredential"
        @delete-app="(app) => (deleteTarget = { kind: 'app', app })"
        @reorder-groups="handleReorder"
      />
    </main>

    <!-- Bottom-Right '+' FAB constrained to 480px column -->
    <FloatingAddButton
      v-if="!editMode && hasAnyGroups"
      @click="openAddCredential()"
    />

    <!-- Bottom Sheets & Alert Dialogs -->
    <CredentialFormSheet
      v-if="showCredentialSheet"
      :existing-identities="existingIdentities"
      :initial-identity="credentialInitialIdentity"
      :editing-app="editingApp"
      :saving="vault.syncing"
      @close="showCredentialSheet = false"
      @save="handleSaveCredential"
      @request-delete="(app) => (deleteTarget = { kind: 'app', app })"
    />

    <EditIdentitySheet
      v-if="showEditIdentitySheet && editingGroup"
      :current-identity="editingGroup.identity"
      :saving="vault.syncing"
      @close="showEditIdentitySheet = false"
      @save="handleSaveIdentity"
    />

    <HistorySheet
      v-if="showHistorySheet"
      :entries="vault.activeHistories"
      @close="showHistorySheet = false"
      @request-clear="deleteTarget = { kind: 'history' }"
    />

    <ChangePinSheet
      v-if="showChangePinSheet"
      @close="showChangePinSheet = false"
    />

    <PinSetupModal
      v-if="showPinSetupInSession"
      as-modal
      @done="showPinSetupInSession = false"
      @cancel="showPinSetupInSession = false"
    />

    <ConflictResolutionSheet
      v-if="showConflictSheet"
      :conflicts="vault.conflicts"
      :duplicate-count="vault.duplicateGroupSets.length"
      @close="showConflictSheet = false"
      @resolve="(id, choice) => vault.resolveConflict(id, choice)"
      @merge-duplicates="vault.mergeDuplicateGroups()"
    />

    <DeleteConfirmSheet
      v-if="deleteTarget && deleteDialogProps"
      :title="deleteDialogProps.title"
      :description="deleteDialogProps.description"
      :confirm-label="deleteDialogProps.confirmLabel"
      :busy="vault.syncing"
      @confirm="handleConfirmDelete"
      @cancel="deleteTarget = null"
    />
  </div>

  <!-- Global Floating Pill Toast -->
  <FloatingToast />
</template>
