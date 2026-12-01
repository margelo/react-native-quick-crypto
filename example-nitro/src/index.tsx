// Order matters: the renderer installs Nitro UI's runtime globals, then ours, then
// RNQC and the polyfills that depend on them.
import { Appearance, registerApp } from 'nitro-ui-renderer';
import './globals';
import './polyfills';
import { App } from './App';

// The shared example colors are a light palette.
Appearance.setColorScheme('light');
registerApp(App);
