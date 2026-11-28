# Deploying PromptGuard and OSXplore

PromptGuard is built to run on your own computer. A public copy is possible, but it is a **demo**, not the same thing:

* Whatever visitors paste is sent to *your* server. It is deleted after about an hour, but it does leave the visitor's computer. The demo says so on every page. Never run the normal (non-demo) version on a public server: it has no login, and its history page would show everyone's scans.
* Demo mode (`PROMPTGUARD_DEMO=1`) switches off History, Overview, Analytics and Settings, deletes scans after an hour, limits each visitor to 20 scans per 10 minutes, and limits uploads to 2 MB and pasted text to 100,000 characters. On Render the demo mode turns on by itself, as a safety net.
* The free plan of a host may sleep when nobody visits. The first visit afterwards can take a minute or more while the app starts.
* The existing public demo is [promptgaurd-2.onrender.com](https://promptgaurd-2.onrender.com). It includes OSXplore at [/os-lab](https://promptgaurd-2.onrender.com/os-lab).

## Deploy updates

The GitHub repository is `KumarSubodh12/PromptGaurd`, and the Render service is configured by `render.yaml`. Push commits to `main`; Render builds from `requirements.txt` and deploys the service. Check the Render service's Events and Logs if the deployment reports a build error.

The public service runs with `PROMPTGUARD_DEMO=1`. Visitors' PromptGuard scan text is sent to the hosted server and deleted after about an hour. Do not submit private or confidential content. The OS Lab shell is virtual and does not execute host commands; the virtual file system is kept in the visitor's browser. The live machine monitor is disabled in public demo mode.

## Create a Render service from scratch

If you fork this repository or create a separate Render service:

1. Connect the GitHub repository in Render.
2. Use the included Blueprint (`render.yaml`), or set:
   * Language: **Python 3**
   * Build command: `pip install -r requirements.txt`
   * Start command: `gunicorn "app:create_app()" --workers 1 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT`
   * Instance type: **Free**
3. Set `PROMPTGUARD_DEMO=1` for any public deployment.
4. Deploy and open the `.onrender.com` address shown by Render.

The repository already has a `.python-version` file (3.13), which Render reads. A `render.yaml` is included if you prefer Render's "Blueprint" option.

## If something goes wrong

* **Build fails:** open the Logs tab. If it complains about a Python version, check that `.python-version` is at the top level of the repository.
* **"Out of memory" or the service keeps restarting:** the free plan has little memory. Try a paid instance, or run PromptGuard locally.
* **Page opens but a scan fails:** check the Logs tab for a Python error.
* **You want to stop the public copy:** delete the service in the Render dashboard.
