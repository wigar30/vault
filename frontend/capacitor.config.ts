import type { CapacitorConfig } from '@capacitor/cli'

const config: CapacitorConfig = {
  appId: 'dev.wigar.vault',
  appName: 'Vault',
  webDir: 'dist',
  server: {
    // HTTPS scheme guarantees Secure Context for WebCrypto (crypto.subtle) inside Android WebView.
    androidScheme: 'https',
  },
  android: {
    allowMixedContent: false,
  },
}

export default config
