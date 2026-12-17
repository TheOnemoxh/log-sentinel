import { createBrowserRouter } from 'react-router'
import { Layout } from './components/Layout'
import { Login } from './pages/Login'

// Pages load on demand so the login screen does not pay for the charting library.
export const router = createBrowserRouter([
  { path: '/login', element: <Login /> },
  {
    element: <Layout />,
    children: [
      { path: '/', lazy: async () => ({ Component: (await import('./pages/Overview')).Overview }) },
      { path: '/alerts', lazy: async () => ({ Component: (await import('./pages/Alerts')).Alerts }) },
      { path: '/alerts/:id', lazy: async () => ({ Component: (await import('./pages/AlertDetail')).AlertDetail }) },
      { path: '/events', lazy: async () => ({ Component: (await import('./pages/Events')).Events }) },
      { path: '/rules', lazy: async () => ({ Component: (await import('./pages/Rules')).Rules }) },
      { path: '/sources', lazy: async () => ({ Component: (await import('./pages/Sources')).Sources }) },
    ],
  },
])
