# SISTEMA NPOR - pacote pronto para o servidor

## Estrutura

```text
back-end/
├── app.py
├── requirements.txt
├── uploads/
└── templates/
    └── index.html
```

## Como subir

### Linux
```bash
cd back-end
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

### Windows PowerShell
```powershell
cd back-end
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Acesse em `http://IP_DO_SERVIDOR:8000`.

## Usuários iniciais
- admin / admin123
- comandante / cmt2024
- sargenteante / sgt2024
- instrutor / inst2024
- secao_ensino / ensino2024

## Observações
- `database.db` será criado automaticamente na primeira execução.
- Os anexos ficarão em `back-end/uploads/`.
- O front já está dentro de `back-end/templates/index.html`.
