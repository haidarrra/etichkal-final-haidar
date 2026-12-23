'use strict';

// Interaksi unggahan: sorot area drop dan tampilkan nama berkas terpilih.
(() => {
  const input = document.getElementById('file');
  const drop = document.getElementById('drop');
  const status = document.getElementById('file-status');
  if (!input || !drop || !status) {
    return;
  }

  const showName = () => {
    const file = input.files && input.files[0];
    status.textContent = file
      ? `${file.name} (${(file.size / 1024).toFixed(1)} KB)`
      : status.dataset.default || 'Belum ada berkas dipilih.';
  };

  ['dragenter', 'dragover'].forEach((type) => {
    drop.addEventListener(type, (event) => {
      event.preventDefault();
      drop.classList.add('over');
    });
  });

  ['dragleave', 'drop'].forEach((type) => {
    drop.addEventListener(type, (event) => {
      event.preventDefault();
      drop.classList.remove('over');
    });
  });

  drop.addEventListener('drop', (event) => {
    const files = event.dataTransfer && event.dataTransfer.files;
    if (!files || !files.length) {
      return;
    }
    try {
      const transfer = new DataTransfer();
      transfer.items.add(files[0]);
      input.files = transfer.files;
      showName();
    } catch (error) {
      // Peramban lama: pengguna tetap bisa memilih lewat dialog berkas.
    }
  });

  drop.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      input.click();
    }
  });

  input.addEventListener('change', showName);
})();
