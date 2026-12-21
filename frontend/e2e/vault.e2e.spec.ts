import { expect, test, type Page } from '@playwright/test'

const BOOTSTRAP_TOKEN = 'e2e-bootstrap-secret'

async function enterPin(page: Page, pin: string): Promise<void> {
  for (const ch of pin) {
    await page.getByRole('button', { name: ch, exact: true }).click()
  }
}

test('Vault full-stack E2E flow & security invariants', async ({ page }) => {
  const externalRequests: string[] = []
  const badProtoResponses: string[] = []
  let apiCallCount = 0

  page.on('request', (req) => {
    const url = req.url()
    if (
      url.includes('fonts.googleapis.com') ||
      url.includes('fonts.gstatic.com') ||
      url.includes('cdn.tailwindcss.com')
    ) {
      externalRequests.push(url)
    }
  })

  page.on('response', (res) => {
    const url = res.url()
    if (url.includes('/api/v1/')) {
      apiCallCount++
      const ct = (res.headers()['content-type'] ?? '').toLowerCase()
      if (!ct.startsWith('application/x-protobuf')) {
        badProtoResponses.push(`${url}: ${ct}`)
      }
    }
  })

  // Desktop viewport check (centered max-w-[480px] shell)
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.goto('/')

  // 1. Bootstrap with generated 256-bit Recovery Key
  await expect(page.getByRole('heading', { name: 'Initialize Vault' })).toBeVisible()
  const recoveryKey = (await page.getByTestId('recovery-key-display').textContent())?.trim() ?? ''
  expect(recoveryKey.replace(/-/g, '').length).toBe(52)

  await page.getByLabel('I have saved my Recovery Key').check()
  await page.locator('#bootstrap-token-input').fill(BOOTSTRAP_TOKEN)
  await page.getByRole('button', { name: 'Create Vault' }).click()

  // Handle optional WebAuthn PRF offer if Chrome exposes capability
  const skipPasskeyBtn = page.getByRole('button', { name: 'Skip for now' })
  const pinSetupHeading = page.getByRole('heading', { name: 'Create Security PIN (1/2)' })
  await Promise.race([
    skipPasskeyBtn.waitFor({ state: 'visible' }).catch(() => {}),
    pinSetupHeading.waitFor({ state: 'visible' }).catch(() => {}),
  ])
  if (await skipPasskeyBtn.isVisible()) {
    await skipPasskeyBtn.click()
  }

  // 2. First-Time Session PIN Setup (1/2 -> 2/2)
  await expect(pinSetupHeading).toBeVisible()
  await enterPin(page, '123456')
  await expect(page.getByRole('heading', { name: 'Confirm Security PIN (2/2)' })).toBeVisible()
  await enterPin(page, '123456')

  // 3. Empty State
  await expect(page.getByText('No credentials saved yet')).toBeVisible()

  // Check centered max-width: 480px shell on desktop 1280px
  const mainWidth = await page.locator('main').evaluate((el) => el.getBoundingClientRect().width)
  expect(mainWidth).toBeLessThanOrEqual(480.5)
  expect(mainWidth).toBeGreaterThan(430)

  // 4. Add Group 1: test@mail.com -> Gmail (Password + 2 PINs)
  await page.getByRole('button', { name: 'Add First Credential' }).click()
  await page.locator('#cred-identity').fill('test@mail.com')
  await page.locator('#cred-app-name').fill('Gmail')
  await page.locator('#cred-password').fill('k9!mP#4vQz2x')
  await expect(page.locator('#cred-password')).toHaveAttribute('type', 'text')
  await page.getByRole('button', { name: 'Add PIN' }).click()
  await page.getByPlaceholder('PIN Label').nth(0).fill('PIN Gmail')
  await page.getByPlaceholder('PIN Number').nth(0).fill('123456')
  await page.getByRole('button', { name: 'Add PIN' }).click()
  await page.getByPlaceholder('PIN Label').nth(1).fill('PIN Recovery')
  await page.getByPlaceholder('PIN Number').nth(1).fill('884920')
  await page.getByRole('button', { name: 'Save' }).click()

  // Verify plaintext visible (zero masking, zero eye reveal icon)
  await expect(page.getByText('test@mail.com')).toBeVisible()
  await expect(page.getByText('k9!mP#4vQz2x')).toBeVisible()
  await expect(page.getByText('884920')).toBeVisible()
  await expect(page.locator('input[type="password"]')).toHaveCount(0)

  // 5. Add Group 2: @wigar_dev -> BCA Mobile (PIN-only)
  await page.getByRole('button', { name: 'Add credential' }).click()
  await page.locator('#cred-identity').fill('@wigar_dev')
  await page.locator('#cred-app-name').fill('BCA Mobile')
  await page.getByRole('button', { name: 'Add PIN' }).click()
  await page.getByPlaceholder('PIN Label').nth(0).fill('PIN Akses')
  await page.getByPlaceholder('PIN Number').nth(0).fill('551290')
  await page.getByRole('button', { name: 'Save' }).click()

  await expect(page.getByText('@wigar_dev')).toBeVisible()
  await expect(page.getByText('BCA Mobile')).toBeVisible()
  await expect(page.getByText('551290')).toBeVisible()

  // 6. Tap-to-copy toast
  await page.getByText('k9!mP#4vQz2x').click()
  await expect(page.getByText('Copied')).toBeVisible()

  // 7. Real-time Search
  const searchInput = page.getByPlaceholder('Search email, app, or PIN...')
  await searchInput.fill('884920')
  await expect(page.getByText('1 matching app across 1 group')).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Gmail' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'BCA Mobile' })).toBeHidden()
  await page.getByRole('button', { name: 'Clear search' }).click()
  await expect(page.getByRole('heading', { name: 'BCA Mobile' })).toBeVisible()

  // 8. Edit Mode: rename test@mail.com -> primary@mail.com + reorder groups
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Edit Mode' })).toBeVisible()
  await page.getByRole('button', { name: 'Edit test@mail.com' }).click()
  await page.locator('#edit-identity-input').fill('primary@mail.com')
  await page.getByRole('button', { name: 'Save' }).click()
  await expect(page.getByText('primary@mail.com')).toBeVisible()

  await page.getByRole('button', { name: 'Reorder Groups' }).click()
  await expect(page.getByText('Apps collapsed.')).toBeVisible()
  // Move @wigar_dev (index 1) up above primary@mail.com (index 0)
  await page.getByRole('button', { name: 'Move group up' }).nth(1).click()
  await page.getByRole('button', { name: 'Done Reordering' }).click()
  await page.getByRole('button', { name: 'Done', exact: true }).click()

  // 9. Change PIN (123456 -> 654321 -> 654321)
  await page.getByRole('button', { name: 'Change PIN' }).click()
  await expect(page.getByRole('heading', { name: 'Enter Current PIN' })).toBeVisible()
  await enterPin(page, '123456')
  await expect(page.getByRole('heading', { name: 'New PIN' })).toBeVisible()
  await enterPin(page, '654321')
  await expect(page.getByRole('heading', { name: 'Confirm New PIN' })).toBeVisible()
  await enterPin(page, '654321')
  await expect(page.getByText('PIN updated')).toBeVisible()

  // 10. Lock -> wrong PIN shake -> unlock with new PIN
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await page.getByRole('button', { name: 'Lock', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Enter PIN' })).toBeVisible()
  await enterPin(page, '000000')
  await expect(page.getByText('Incorrect PIN. Try again')).toBeVisible()
  await page.waitForTimeout(1150) // respect exponential backoff (1s after 1st fail)
  await enterPin(page, '654321')
  await expect(page.getByText('primary@mail.com')).toBeVisible()

  // 11. Reload opens PIN Lock Screen (persistent server PIN) -> unlock with 6-digit PIN directly
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Enter PIN' })).toBeVisible()
  await enterPin(page, '654321')

  // Verify reordered & renamed records persisted decrypted
  await expect(page.getByText('@wigar_dev')).toBeVisible()
  await expect(page.getByText('primary@mail.com')).toBeVisible()
  const groupTexts = await page.locator('main section > div:first-child span.truncate').allTextContents()
  expect(groupTexts[0]).toBe('@wigar_dev')
  expect(groupTexts[1]).toBe('primary@mail.com')

  // 12. 5x wrong PIN forces server wipe & redirect to RecoveryUnlockView (no PIN option left)
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await page.getByRole('button', { name: 'Lock', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Enter PIN' })).toBeVisible()
  const waits = [1150, 2150, 5150, 5150, 0]
  for (let i = 0; i < 5; i++) {
    await enterPin(page, '999999')
    if (i < 4) {
      await expect(page.getByText(/Incorrect PIN\./)).toBeVisible()
      await page.waitForTimeout(waits[i]!)
    }
  }
  await expect(page.getByRole('heading', { name: 'Unlock Vault' })).toBeVisible()
  await expect(page.getByText('PIN disabled after 5 failed attempts. Unlock with your Recovery Key.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Unlock with 6-digit PIN' })).toHaveCount(0)

  // Unlock back with Recovery Key -> since PIN was wiped, prompts to create a new PIN once
  await page.locator('#recovery-key-input').fill(recoveryKey)
  await page.getByRole('button', { name: 'Unlock', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Create Security PIN (1/2)' })).toBeVisible()
  await enterPin(page, '223344')
  await expect(page.getByRole('heading', { name: 'Confirm Security PIN (2/2)' })).toBeVisible()
  await enterPin(page, '223344')

  // 13. Delete group with DeleteConfirmSheet alertdialog
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await page.getByRole('button', { name: 'Delete @wigar_dev' }).click()
  const alertDialog = page.getByRole('alertdialog')
  await expect(alertDialog).toBeVisible()
  await expect(alertDialog).toContainText('Delete @wigar_dev?')
  await alertDialog.getByRole('button', { name: 'Delete Group' }).click()
  await expect(page.getByText('@wigar_dev')).toHaveCount(0)
  await page.getByRole('button', { name: 'Done', exact: true }).click()

  // 14. Change History -> Clear -> Confirm
  await page.getByRole('button', { name: 'Change history' }).click()
  await expect(page.getByRole('dialog', { name: 'Change History' })).toBeVisible()
  await page.getByRole('button', { name: 'Clear' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Clear History' }).click()
  await expect(page.getByText('No changes recorded yet')).toBeVisible()
  await page.getByRole('dialog', { name: 'Change History' }).getByRole('button', { name: 'Close' }).click()

  // 15. Dark mode toggle + mobile viewport check
  await page.getByRole('button', { name: 'Toggle dark mode' }).click()
  const isDark = await page.evaluate(() => document.documentElement.classList.contains('dark'))
  expect(isDark).toBe(true)
  const darkBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  expect(darkBg).toBe('rgb(19, 19, 19)') // #131313

  await page.setViewportSize({ width: 390, height: 844 })
  await expect(page.getByText('primary@mail.com')).toBeVisible()

  // 16. Security assertions
  const localKeys = await page.evaluate(() => Object.keys(localStorage))
  expect(localKeys).toEqual(['vault_theme'])
  const sessionKeys = await page.evaluate(() => Object.keys(sessionStorage))
  expect(sessionKeys).toEqual([])
  expect(externalRequests).toEqual([])
  expect(badProtoResponses).toEqual([])
  expect(apiCallCount).toBeGreaterThan(0)
})
