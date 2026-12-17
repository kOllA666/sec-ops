/// <reference types="vite/client" />
import type { SecOpsApi } from '../../shared/api'

declare global {
  interface Window {
    secops: SecOpsApi
  }
}

export {}
