"""Keep only the virtual Ethernet PMD needed by this example (no host drivers)."""
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
config = path.read_text()
config = re.sub(r"^(CONFIG_RTE_LIBRTE_\w*PMD\w*)=y$", r"\1=n", config, flags=re.M)
for key, value in {
    "CONFIG_RTE_LIBRTE_PMD_AF_PACKET": "y",
    "CONFIG_RTE_LIBRTE_VIRTIO_PMD": "y",
    "CONFIG_RTE_VIRTIO_USER": "y",
    "CONFIG_RTE_LIBRTE_KNI": "n",
    "CONFIG_RTE_KNI_KMOD": "n",
    "CONFIG_RTE_BUILD_SHARED_LIB": "n",
}.items():
    config = re.sub(rf"^{key}=.*$", f"{key}={value}", config, flags=re.M)
path.write_text(config)
