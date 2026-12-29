# habesha-superapp

```
git clone --recurse-submodules https://github.com/dagiteferi/habesha-superapp.git
cd habesha-superapp && git switch dev && ./dev.sh sync
```

One repository. Every service has its own history on its own branches and appears here as a submodule.

| Folder | Holds | Branches |
| --- | --- | --- |
| services/<name> | one service | svc/<name>/dev, svc/<name>/main |
| platform/, platform-py/ | shared libraries | svc/platform..., svc/platform-py... |
| mocks/mock-server | fake providers | svc/mock-server/... |
| contracts/ | OpenAPI and event schemas | dev, main |
| deploy/ | local Docker Compose | dev, main |

Work on `dev`; every `main` branch changes only by pull request. See `./dev.sh`.
