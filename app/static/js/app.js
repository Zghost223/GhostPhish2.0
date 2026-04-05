document.addEventListener('DOMContentLoaded', () => {
    const sidebar = document.getElementById('sidebar');
    const toggle = document.querySelector('[data-sidebar-toggle]');
    if (toggle && sidebar) {
        toggle.addEventListener('click', () => sidebar.classList.toggle('open'));
    }

    document.querySelectorAll('[data-flash]').forEach((flash) => {
        const close = flash.querySelector('[data-flash-close]');
        if (close) {
            close.addEventListener('click', () => flash.remove());
        }
        window.setTimeout(() => {
            flash.style.opacity = '0';
            flash.style.transform = 'translateY(-6px)';
            window.setTimeout(() => flash.remove(), 240);
        }, 5000);
    });

    document.querySelectorAll('[data-dropzone]').forEach((dropzone) => {
        const input = dropzone.querySelector('[data-dropzone-input]');
        if (!input) return;

        const syncLabel = () => {
            const title = dropzone.querySelector('.dropzone-title');
            if (title && input.files.length > 0) {
                title.textContent = input.files[0].name;
            }
        };

        ['dragenter', 'dragover'].forEach((eventName) => {
            dropzone.addEventListener(eventName, (event) => {
                event.preventDefault();
                dropzone.classList.add('dragover');
            });
        });

        ['dragleave', 'drop'].forEach((eventName) => {
            dropzone.addEventListener(eventName, (event) => {
                event.preventDefault();
                dropzone.classList.remove('dragover');
            });
        });

        dropzone.addEventListener('drop', (event) => {
            if (!event.dataTransfer?.files?.length) return;
            input.files = event.dataTransfer.files;
            syncLabel();
        });

        input.addEventListener('change', syncLabel);
    });

    document.querySelectorAll('.copy-btn[data-copy]').forEach((button) => {
        button.addEventListener('click', async () => {
            const original = button.textContent;
            try {
                await navigator.clipboard.writeText(button.dataset.copy || '');
                button.textContent = 'Copied';
            } catch (error) {
                button.textContent = 'Copy failed';
            }
            window.setTimeout(() => {
                button.textContent = original;
            }, 1800);
        });
    });

    document.querySelectorAll('.ajax-form').forEach((form) => {
        form.addEventListener('submit', () => {
            const submit = form.querySelector('button[type="submit"]');
            if (!submit) return;
            submit.dataset.originalText = submit.textContent;
            submit.textContent = form.dataset.loadingText || 'Working...';
            submit.disabled = true;
        });
    });

    document.querySelectorAll('[data-confirm-password-form]').forEach((form) => {
        form.addEventListener('submit', (event) => {
            const password = form.querySelector('[data-password]');
            const confirm = form.querySelector('[data-password-confirm]');
            if (password && confirm && password.value !== confirm.value) {
                event.preventDefault();
                confirm.setCustomValidity('Passwords do not match');
                confirm.reportValidity();
                confirm.addEventListener('input', () => confirm.setCustomValidity(''), { once: true });
            }
        });
    });
});
