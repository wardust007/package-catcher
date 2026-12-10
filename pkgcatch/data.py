"""Reference data: well-known packages (typosquat targets) and known-malicious packages.

Lists are deliberately small and offline so the hook stays fast. Extend them freely.
"""

POPULAR = {
    "npm": set("""
react react-dom vue svelte next nuxt vite webpack webpack-cli rollup esbuild parcel typescript ts-node tsx
eslint prettier jest mocha chai vitest cypress playwright puppeteer puppeteer-core lodash lodash-es underscore
ramda axios node-fetch got request superagent express koa fastify socket.io socket.io-client ws cors
body-parser cookie-parser helmet morgan dotenv cross-env nodemon pm2 concurrently rimraf mkdirp glob minimatch
chokidar fs-extra graceful-fs chalk colors debug commander yargs inquirer ora boxen moment dayjs date-fns luxon
uuid nanoid classnames clsx styled-components tailwindcss postcss autoprefixer sass less redux react-redux
mobx zustand react-router react-router-dom swr graphql apollo-server mongoose mongodb mysql mysql2 pg
sequelize typeorm prisma knex redis ioredis sqlite sqlite3 better-sqlite3 jsonwebtoken bcrypt bcryptjs passport
crypto-js validator joi yup zod ajv async bluebird rxjs immer immutable jquery bootstrap d3 three chart.js
echarts electron electron-builder sharp jimp multer formidable busboy nodemailer winston pino bunyan semver qs
query-string path-to-regexp cheerio jsdom xml2js js-yaml yaml ini minimist cross-spawn execa shelljs open
node-sass husky lint-staged core-js regenerator-runtime tslib source-map-support react-native expo gatsby
ember-cli handlebars ejs pug mustache marked markdown-it highlight.js openai langchain firebase aws-sdk stripe
twilio discord.js telegraf serve http-server live-server json-server compression http-proxy
http-proxy-middleware eventemitter3 event-stream through2 readable-stream string-width strip-ansi ansi-styles
ansi-regex supports-color wrap-ansi color-convert color-name has-flag escape-string-regexp ms once inherits
safe-buffer iconv-lite form-data mime mime-types ua-parser-js coa rc node-ipc faker fluent-ffmpeg
eslint-scope babel-loader css-loader style-loader file-loader html-webpack-plugin nx turbo lerna yarn pnpm npm
@babel/core @babel/preset-env @babel/preset-react @types/node @types/react @angular/core @angular/cli
@nestjs/core @nestjs/common @reduxjs/toolkit @tanstack/react-query @apollo/client @prisma/client
@emotion/react @mui/material @playwright/test @faker-js/faker @anthropic-ai/sdk @aws-sdk/client-s3
@testing-library/react @vue/cli @sveltejs/kit @hapi/hapi
""".split()),
    "pypi": set("""
requests urllib3 certifi charset-normalizer idna six setuptools wheel pip numpy pandas scipy matplotlib
seaborn scikit-learn scikit-image tensorflow keras torch torchvision torchaudio transformers datasets
tokenizers huggingface-hub accelerate diffusers sentence-transformers openai anthropic langchain
langchain-core langchain-openai llama-index tiktoken pydantic pydantic-core fastapi uvicorn starlette flask
django djangorestframework sqlalchemy alembic psycopg2 psycopg2-binary psycopg pymysql mysqlclient redis
celery boto3 botocore s3transfer awscli google-cloud-storage google-api-python-client azure-storage-blob
jinja2 markupsafe click typer rich colorama tqdm pyyaml toml tomli python-dotenv python-dateutil pytz
tzdata attrs packaging pyparsing cryptography pyopenssl paramiko bcrypt pyjwt jsonschema httpx httpcore
aiohttp websockets websocket-client beautifulsoup4 lxml html5lib selenium playwright scrapy pillow
opencv-python opencv-contrib-python imageio pytest pytest-cov coverage mock tox nox black flake8 pylint mypy
isort ruff pre-commit sphinx jupyter notebook jupyterlab ipython ipykernel nltk spacy gensim xgboost
lightgbm catboost statsmodels sympy networkx plotly dash streamlit gradio bokeh pyarrow polars dask numba
cython protobuf grpcio gunicorn gevent greenlet psutil docker kubernetes ansible fabric invoke
requests-oauthlib oauthlib simplejson ujson orjson msgpack marshmallow wrapt decorator cachetools filelock
platformdirs virtualenv poetry pipenv uv setuptools-scm jellyfish dateparser arrow pendulum faker chardet
cffi pycparser pycryptodome pynacl ldap3 pyserial pygame kivy pyqt5 pyside6 discord-py
python-telegram-bot tweepy slack-sdk twilio stripe sentry-sdk loguru structlog tenacity retrying backoff
schedule apscheduler watchdog pyautogui pywin32 pyinstaller nuitka tensorboard onnx onnxruntime
ultralytics xlrd openpyxl xlsxwriter python-docx pypdf pypdf2 reportlab markdown pygments docutils
num2words mcp
""".split()),
    "cargo": set("""
serde serde_json tokio rand clap anyhow thiserror log env_logger tracing tracing-subscriber reqwest hyper
axum actix-web regex lazy_static once_cell chrono itertools futures async-trait bytes syn quote proc-macro2
libc bitflags uuid base64 sha2 rayon crossbeam parking_lot diesel sqlx tonic prost warp rocket image toml
url time hex dirs tempfile walkdir
""".split()),
}

# name -> (bad versions or None for "every version", reason)
_HACKTASK = "2017 'hacktask' typosquat campaign that stole environment variables"
_SKCSIRT = "malicious typosquat removed from PyPI after the 2017 SK-CSIRT report"
_CHALK_2025 = "compromised release from the Sept 2025 npm maintainer phishing attack (crypto-wallet stealer)"

MALICIOUS = {
    "npm": {
        **{n: (None, _HACKTASK) for n in """
crossenv cross-env.js d3.js fabric-js ffmepg gruntcli http-proxy.js jquery.js mariadb mongose mssql.js
mssql-node mysqljs nodecaffe nodefabric node-fabric nodeffmpeg nodemailer-js nodemailer.js nodemssql
node-opencv node-opensl node-openssl noderequest nodesass nodesqlite node-sqlite node-tkinter opencv.js
openssl.js proxy.js shadowsock smb sqlite.js sqliter sqlserver tkinter
""".split()},
        "flatmap-stream": (None, "backdoor injected via event-stream to steal bitcoin wallets (2018)"),
        "event-stream": (["3.3.6"], "pulled in the flatmap-stream backdoor (2018)"),
        "eslint-scope": (["3.7.2"], "compromised release that stole npm tokens (2018)"),
        "ua-parser-js": (["0.7.29", "0.8.0", "1.0.0"], "hijacked release shipping a crypto miner and password stealer (2021)"),
        "coa": (["2.0.3", "2.0.4", "2.1.1", "2.1.3", "3.0.1", "3.1.3"], "hijacked release shipping a password stealer (2021)"),
        "rc": (["1.2.9", "1.3.9", "2.3.9"], "hijacked release shipping a password stealer (2021)"),
        "node-ipc": (["10.1.1", "10.1.2", "10.1.3"], "protestware that overwrote files on some machines (2022)"),
        "peacenotwar": (None, "protestware payload pulled in by node-ipc (2022)"),
        "colors": (["1.4.1", "1.4.2", "1.4.44-liberty-2"], "sabotaged release that prints an endless loop (2022)"),
        "faker": (["6.6.6"], "sabotaged release by its maintainer (2022)"),
        "chalk": (["5.6.1"], _CHALK_2025),
        "debug": (["4.4.2"], _CHALK_2025),
        "ansi-styles": (["6.2.2"], _CHALK_2025),
        "strip-ansi": (["7.1.1"], _CHALK_2025),
        "ansi-regex": (["6.2.1"], _CHALK_2025),
        "supports-color": (["10.2.1"], _CHALK_2025),
        "wrap-ansi": (["9.0.1"], _CHALK_2025),
        "color-convert": (["3.1.1"], _CHALK_2025),
    },
    "pypi": {
        **{n: (None, _SKCSIRT) for n in
           "acqusition apidev-coop bzip crypt django-server pwd setup-tools telnet urlib3 urllib".split()},
        "jeilyfish": (None, "typosquat of jellyfish that stole SSH and GPG keys (2019)"),
        "python3-dateutil": (None, "typosquat of python-dateutil that stole SSH and GPG keys (2019)"),
        "colourama": (None, "typosquat of colorama that hijacked crypto addresses in the clipboard (2018)"),
        "ctx": (None, "hijacked package that sent AWS keys to an attacker (2022)"),
        "torchtriton": (None, "dependency-confusion package that stole data from PyTorch nightly users (2022)"),
        "discordpydebug": (None, "remote-access trojan posing as a Discord debug tool (2025)"),
        "ultralytics": (["8.3.41", "8.3.42", "8.3.45", "8.3.46"], "compromised release that shipped a crypto miner (Dec 2024)"),
    },
    "cargo": {},
}

DEFAULT_REGISTRIES = (
    "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "pypi.python.org",
    "files.pythonhosted.org", "crates.io", "index.crates.io",
)
