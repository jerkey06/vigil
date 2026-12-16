import tomllib

import pytest
from typer.testing import CliRunner

from vigil_investigate.app import config
from vigil_investigate.app import setup as setup_app
from vigil_investigate.cli.main import app
from vigil_investigate.tools import intel as intel_tools
from vigil_investigate.tools.intel import ProviderError


def test_save_keeps_other_keys_and_writes_valid_toml(cfg):
    cfg.write_text('[logs]\nlevel = "DEBUG"\n', encoding="utf-8")
    config.save({"general.analyst": 'Ana "la" \\ Núñez', "intel.providers": ["otx"]})
    config.save({"limits.max_tokens": 5000})
    data = tomllib.loads(cfg.read_text(encoding="utf-8"))
    assert data == {
        "general": {"analyst": 'Ana "la" \\ Núñez'},
        "intel": {"providers": ["otx"]},
        "limits": {"max_tokens": 5000},
        "logs": {"level": "DEBUG"},
    }


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"ui.theme": "rosa"}, "ui.theme debe ser uno de"),
        ({"intel.providers": ["shodan"]}, "intel.providers solo admite"),
        ({"limits.max_tokens": "mucho"}, "debe ser un entero"),
        ({"llm.api_key": "x"}, "clave desconocida"),
    ],
)
def test_save_refuses_invalid_values_and_writes_nothing(cfg, values, message):
    with pytest.raises(ValueError, match=message):
        config.save(values)
    assert not cfg.exists()


def test_check_key_tells_rejected_from_unknown(net, monkeypatch):
    setup_app.check_key("OPENROUTER_API_KEY", "sk-buena")
    with pytest.raises(ValueError, match="rechazó"):
        setup_app.check_key("VIRUSTOTAL_API_KEY", "mala")

    def offline(url, headers, timeout):
        raise ProviderError("sin red", retryable=True)

    monkeypatch.setattr(intel_tools, "http_get", offline)
    with pytest.raises(setup_app.Unreachable, match="sin red"):
        setup_app.check_key("OTX_API_KEY", "buena")


def test_model_lists_and_suggestions(net):
    models = setup_app.list_models("local", "http://127.0.0.1:8080/v1/chat/completions")
    assert net[-1][0] == "http://127.0.0.1:8080/v1/models"
    setup_app.check_model("x/otro", models)
    with pytest.raises(ValueError, match=r"¿Quizá openai/gpt-4o, openai/gpt-4o-mini\?"):
        setup_app.check_model("gpt-4o", models)


def test_init_yes_writes_options_and_warns_about_missing_keys(cfg, tmp_path):
    seed = tmp_path / "equipo.toml"
    seed.write_text('[general]\nanalyst = "equipo"\nlanguage = "es"\n', encoding="utf-8")
    res = CliRunner().invoke(
        app,
        ["init", "-y", "--no-check", "--from-file", str(seed), "--language", "en"]
        + ["--intel-providers", "virustotal", "--internal-domains", "corp.example, lab.example"],
    )
    assert res.exit_code == 0, res.output
    data = tomllib.loads(cfg.read_text(encoding="utf-8"))
    assert data["general"] == {
        "language": "en",  # la opción gana al archivo
        "analyst": "equipo",
        "internal_domains": ["corp.example", "lab.example"],
    }
    output = " ".join(res.output.split())
    assert "falta OPENROUTER_API_KEY" in output
    assert "falta VIRUSTOTAL_API_KEY" in output


def test_init_yes_rejects_bad_values(cfg):
    res = CliRunner().invoke(app, ["init", "-y", "--no-check", "--intel-providers", "shodan"])
    assert res.exit_code == 2
    assert "solo admite" in " ".join(res.output.split())
    assert CliRunner().invoke(app, ["init", "-y", "--theme", "rosa"]).exit_code == 2
    assert not cfg.exists()


def test_init_yes_checks_the_model_when_it_can(cfg, net):
    res = CliRunner().invoke(app, ["init", "-y", "--model", "gpt-4o"])
    assert res.exit_code == 2
    assert "¿Quizá" in res.output
    assert not cfg.exists()


def test_interactive_init_validates_key_and_model(cfg, net, memory_keyring):
    answers = [
        "en",  # idioma
        "",  # apariencia: auto
        "",  # proveedor: openrouter
        "sk-mala",  # rechazada: la vuelve a pedir
        "sk-buena",
        "gpt-4o-x",  # no existe: sugiere y la vuelve a pedir
        "",  # modelo por defecto
        "",  # política: remote_pseudonymized con un modelo remoto
        "ana",
        "",  # carpeta de originales por defecto
        "corp.example",
        "y",  # OTX
        "",  # sin clave de OTX
        "n",  # VirusTotal
        "",  # herramientas por caso
        "50000",
        "n",  # sin base gestionada
    ]
    res = CliRunner().invoke(app, ["init"], input="\n".join(answers) + "\n")
    assert res.exit_code == 0, res.output
    assert "sk-buena" not in res.output
    # Desde la primera respuesta (idioma en) el asistente sigue en inglés.
    assert "Appearance (auto, dark, light, plain)" in res.output
    assert "rejected the key" in res.output
    assert "Did you mean" in res.output
    assert memory_keyring.store[("vigil", "OPENROUTER_API_KEY")] == "sk-buena"
    assert tomllib.loads(cfg.read_text(encoding="utf-8")) == {
        "general": {
            "language": "en",
            "analyst": "ana",
            "artifact_dir": str(config.data_dir() / "artefactos"),
            "data_policy": "remote_pseudonymized",
            "internal_domains": ["corp.example"],
        },
        "llm": {"provider": "openrouter", "model": "openai/gpt-4o-mini"},
        "intel": {"providers": ["otx"]},
        "limits": {"max_tool_calls": 30, "max_tokens": 50000},
        "ui": {"theme": "auto"},
    }


def test_interactive_local_model_needs_no_key_and_only_asks_what_is_missing(cfg, net):
    # URL, modelo, política, analista, originales, dominios, OTX, VirusTotal, límites y base.
    answers = ["", "x/otro", "", "", "", "", "n", "n", "", "", "n"]
    res = CliRunner().invoke(
        app,
        ["init", "--provider", "local", "--language", "es", "--theme", "plain"],
        input="\n".join(answers) + "\n",
    )
    assert res.exit_code == 0, res.output
    assert "Modelos del servidor local: openai/gpt-4o, openai/gpt-4o-mini, x/otro" in res.output
    assert "OPENROUTER_API_KEY" not in res.output
    data = tomllib.loads(cfg.read_text(encoding="utf-8"))
    assert data["llm"] == {
        "provider": "local",
        "model": "x/otro",
        "local_url": setup_app.DEFAULT_URL,
    }
    assert data["general"]["data_policy"] == "local"
    assert net[0][0] == "http://127.0.0.1:11434/v1/models"
