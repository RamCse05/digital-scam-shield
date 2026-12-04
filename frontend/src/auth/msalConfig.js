import { PublicClientApplication } from '@azure/msal-browser'

export const msalConfig = {
  auth: {
    clientId: 'cdab66e1-f970-4e6f-a391-9588768a626e',
    authority: 'https://login.microsoftonline.com/47911123-9eb1-426d-bbca-139905f0b502',
    redirectUri: 'https://52.74.191.62.sslip.io/admin',
    postLogoutRedirectUri: 'https://52.74.191.62.sslip.io/',
  },
  cache: {
    cacheLocation: 'sessionStorage',
    storeAuthStateInCookie: false,
  },
}

export const msalInstance = new PublicClientApplication(msalConfig)

let _initPromise = null
let _cachedIdToken = ''

export async function ensureMsalReady() {
  if (!_initPromise) {
    _initPromise = (async () => {
      await msalInstance.initialize()
      const redirectRes = await msalInstance.handleRedirectPromise().catch(() => null)
      if (redirectRes?.account) {
        msalInstance.setActiveAccount(redirectRes.account)
      } else {
        const accounts = msalInstance.getAllAccounts()
        if (accounts.length > 0 && !msalInstance.getActiveAccount()) {
          msalInstance.setActiveAccount(accounts[0])
        }
      }
    })()
  }
  await _initPromise
}

export async function loginAdminWithEntra() {
  await ensureMsalReady()
  const account = msalInstance.getActiveAccount() || msalInstance.getAllAccounts()[0]

  if (!account) {
    await msalInstance.loginRedirect({
      scopes: ['openid', 'profile', 'email'],
    })
    return null
  }

  const tokenRes = await msalInstance.acquireTokenSilent({
    account,
    scopes: ['openid', 'profile', 'email'],
  })
  _cachedIdToken = tokenRes.idToken || ''
  return tokenRes
}

export async function getAuthToken() {
  if (_cachedIdToken) {
    return _cachedIdToken
  }
  const tokenRes = await loginAdminWithEntra()
  return tokenRes?.idToken || ''
}

export async function getActiveRoles() {
  await ensureMsalReady()
  const account = msalInstance.getActiveAccount() || msalInstance.getAllAccounts()[0]
  return account?.idTokenClaims?.roles || []
}

export async function isCurrentUserAdmin() {
  const roles = await getActiveRoles()
  return Array.isArray(roles) && roles.includes('SOC.Admin')
}
