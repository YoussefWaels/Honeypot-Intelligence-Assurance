import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { afterEach, vi } from 'vitest';

// Whole pages are rendered, which takes longer when several test files run at once.
configure({ asyncUtilTimeout: 3000 });
// jsdom has no layout, and may lack modal dialogs.
globalThis.ResizeObserver ??= class {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
};
HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) {
  this.setAttribute('open', '');
};
HTMLDialogElement.prototype.close = function (this: HTMLDialogElement) {
  this.removeAttribute('open');
};
// Only identifiers without special characters are used in tests.
vi.stubGlobal('CSS', { escape: (value: string) => value });
window.scrollTo = () => {};
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.stubGlobal('CSS', { escape: (value: string) => value });
});
