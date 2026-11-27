import { fileURLToPath, URL } from 'node:url'
import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [vue()],
  build: {
    emptyOutDir: true,
    outDir: fileURLToPath(new URL('../internal/v2/httpapi/web', import.meta.url)),
    rollupOptions: {
      input: fileURLToPath(new URL('./src/main.js', import.meta.url)),
      output: {
        entryFileNames: 'dashboard.js',
        assetFileNames: 'dashboard.[ext]'
      }
    }
  }
})
