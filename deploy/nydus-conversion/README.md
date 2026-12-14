# Lazy Nydus conversion permissions

This example publishes `example/workload:v1_nydus_v3` alongside the source tag `v1`. The BuildKit identity handles Registry writes. Sandboxd uses a BuildKit API token, its existing Registry pull credentials and the worker ServiceAccount.

## BuildKit cluster

1. In [the RAM policy](acr-repository-policy.json), replace `<REGION>`, `<ACCOUNT_ID>`, `<INSTANCE_ID>`, `<NAMESPACE>` and `<REPOSITORY>` with the values for your ACR repository. Grant the policy to the BuildKit Registry identity. For other source repositories, scope additional grants to the required repository paths. [ACR RAM authorization](https://help.aliyun.com/zh/acr/user-guide/ram-authorization-information)
2. In the namespace running BuildKit, provision a `kubernetes.io/dockerconfigjson` Secret with the `.dockerconfigjson` key. Merge the existing Registry entries with an entry for your actual Registry hostname in `auths`. The examples use `registry-vpc.example.com` as a placeholder. Keep credentials in the secret manager. Include the public hostname separately if image references use it.
3. Set the Helm value `buildctlDaemon.registryAuthSecretName` to the merged Secret name. The daemon reads `/root/.docker/config.json`. Its optional `HEAD /v1/images` lookup also has a separate host allowlist. [BuildKit Registry configuration](https://github.com/inclusionAI/buildkit-service/blob/3928a503cbca0d3aeea954b4671f3416261d70ae/docs/buildctl-daemon.md#L343-L352)

## AKernel cluster

Review [lease-rbac.yaml](lease-rbac.yaml) before applying it in the AKernel cluster. Replace the example ServiceAccount `sandboxd-worker` and namespace `example-workers` with the identity used by your worker DaemonSet. The Role grants permission to get, create and update Leases in the dedicated `sandboxd-conversions` namespace. Retain the worker's existing node-resource permissions.

Provision the BuildKit HTTP API bearer token in the worker namespace through the secret manager. Mount the Secret directory read-only at `/etc/sandboxd/buildkit` with a file named `token` containing the raw token. A directory mount allows Kubernetes to project rotations. Keep the token outside the ConfigMap.

Keep `nydus_suffix = "_nydus_v3"` under `[plugin.image]`. Configure all workers with the same lease namespace and the service root of the same `buildctl-daemon`. The example endpoint is a placeholder. Ensure that Registry routing is disabled in BuildKit’s `default_mode`. For long-running workloads see the [optional local staging policy](../../doc/oci-cache.md#protecting-reads-after-startup).

```toml
[plugin.image.conversion]
enabled = true
lease_namespace = "sandboxd-conversions"
buildkit_endpoint = "https://buildctl.example.com"
buildkit_token_file = "/etc/sandboxd/buildkit/token"
```

When both hostnames below address the same ACR instance, add the following optional mapping to every participating worker. The key is the alias and the value is the canonical authority. Use a single hop. Confirm the instance identity before adding each mapping. Docker and Registry auth still need the actual hosts used by the request.

```toml
[plugin.image.conversion.registry_aliases]
"registry-vpc.example.com" = "registry.example.com"
```

Each Lease protects a 60-second submission window and records up to six attempts per conversion recipe in a rolling hour. The retry budget uses an annotation and the same three RBAC verbs. Keep worker clocks synchronized. A denied Lease request skips the conversion attempt while the sandbox can use OCI. Verify the ServiceAccount's three verbs before rollout. Use a disposable source tag in an authorized test repository to verify that concurrent creates submit one conversion and that a later sandbox can read the published Nydus image.
