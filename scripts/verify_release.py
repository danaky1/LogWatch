"""Verify the frozen sample model, corpus generator and pinned deployment images."""
import hashlib
import json
from pathlib import Path

from logwatch.classification import ModelClassifier
from logwatch import __version__
from scripts.build_dataset import build_dataset


def main():
    manifest = json.loads(Path("release-manifest.json").read_bytes())
    if manifest["product_version"] != __version__:
        raise ValueError("Product version differs from release manifest")
    model_path = Path(manifest["model"])
    model = ModelClassifier(model_path)
    if hashlib.sha256(model_path.read_bytes()).hexdigest() != manifest["model_sha256"] or model.name != manifest["classifier"]:
        raise ValueError("The packaged model does not match the release manifest")
    metadata = json.loads(model_path.read_bytes())["metadata"]
    if metadata["corpus_sha256"] != manifest["training_corpus_sha256"]:
        raise ValueError("The corpus hash referenced by the model has changed")
    corpus = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in build_dataset()).encode("utf-8")
    if hashlib.sha256(corpus).hexdigest() != manifest["training_corpus_lf_sha256"]:
        raise ValueError("The corpus generator has changed")
    deployment = "\n".join(Path(file).read_text(encoding="utf-8") for file in (
        "Dockerfile", "compose.yaml", "experiments/grafana.compose.yaml", "experiments/gitea.compose.yaml",
        "experiments/gitea-1.26.compose.yaml", "deploy/https.compose.yaml"))
    for service, image in manifest["images"].items():
        if image not in deployment:
            raise ValueError(f"{service} image differs from the release manifest")
    print(json.dumps({"classifier": model.name, "model_sha256": manifest["model_sha256"],
                      "corpus_lf_sha256": manifest["training_corpus_lf_sha256"], "images_verified": len(manifest["images"])}))


if __name__ == "__main__":
    main()
