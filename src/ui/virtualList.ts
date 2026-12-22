export class VirtualList<T> {
  private readonly viewport: HTMLElement;
  private readonly spacer: HTMLElement;
  private readonly rowHeight: number;
  private readonly renderRow: (item: T, index: number, el: HTMLElement) => void;
  private items: T[] = [];
  private pool: HTMLElement[] = [];
  private rafId: number | null = null;

  constructor(
    viewport: HTMLElement,
    rowHeight: number,
    renderRow: (item: T, index: number, el: HTMLElement) => void,
  ) {
    this.viewport = viewport;
    this.rowHeight = rowHeight;
    this.renderRow = renderRow;
    this.spacer = document.createElement('div');
    this.spacer.className = 'vlog-spacer';
    this.viewport.innerHTML = '';
    this.viewport.appendChild(this.spacer);
    this.viewport.addEventListener('scroll', () => this.scheduleRender(), { passive: true });
  }

  setItems(items: T[], resetScroll = false): void {
    this.items = items;
    this.spacer.style.height = `${items.length * this.rowHeight}px`;
    if (resetScroll) this.viewport.scrollTop = 0;
    this.render();
  }

  refresh(): void {
    this.render();
  }

  private scheduleRender(): void {
    if (this.rafId !== null) return;
    this.rafId = requestAnimationFrame(() => {
      this.rafId = null;
      this.render();
    });
  }

  private render(): void {
    const viewH = this.viewport.clientHeight || 520;
    const scrollTop = this.viewport.scrollTop;
    const overscan = 6;
    const start = Math.max(0, Math.floor(scrollTop / this.rowHeight) - overscan);
    const end = Math.min(this.items.length, Math.ceil((scrollTop + viewH) / this.rowHeight) + overscan);
    const needed = Math.max(0, end - start);

    while (this.pool.length < needed) {
      const el = document.createElement('div');
      el.className = 'vlog-row';
      this.spacer.appendChild(el);
      this.pool.push(el);
    }

    for (let i = 0; i < this.pool.length; i++) {
      const el = this.pool[i];
      if (i >= needed) {
        el.style.display = 'none';
        continue;
      }
      const idx = start + i;
      el.style.display = 'grid';
      el.style.top = `${idx * this.rowHeight}px`;
      this.renderRow(this.items[idx], idx, el);
    }
  }
}
