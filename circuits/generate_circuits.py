import os
import subprocess
import sys

HEIGHTS = [8, 16, 24]


def generate_zok_file(height, target_dir):
    """Genera il circuito ZoKrates per un'altezza dell'albero Merkle.

    Il veicolo dimostra, senza rivelare quale foglia sia la sua:
      1. di conoscere sk tale che Poseidon(sk, 0) e' una foglia dell'albero
         con radice `radice` (appartenenza ai veicoli registrati);
      2. che nullifier = Poseidon(sk, id_evento) (anti-replay);
      3. che (c1, c2) cifra la sua foglia sotto la chiave pubblica di soglia
         del consorzio `pk` (accountability): c1 = r*G, c2 = foglia + Poseidon(r*pk).
    Input pubblici: id_evento, pk. Output pubblici: nullifier, radice, c1, c2.
    """
    code = []
    code.append('import "hashes/poseidon/poseidon" as poseidon;')
    code.append('import "ecc/babyjubjubParams" as context;')
    code.append('from "ecc/babyjubjubParams" import BabyJubJubParams;')
    code.append('import "ecc/edwardsScalarMult" as scalarMult;')
    code.append('import "utils/pack/bool/nonStrictUnpack256" as unpack256;')
    code.append('')
    code.append('def main(')
    code.append('    private field chiave_segreta,')
    code.append(f'    private field[{height}] percorso_fratelli,')
    code.append(f'    private bool[{height}] selettori,')
    code.append('    private field casualita,')
    code.append('    field id_evento,')
    code.append('    field[2] pk')
    code.append(') -> (field, field, field[2], field) {')
    code.append('    // 1. Foglia del veicolo e nullifier')
    code.append('    field mia_foglia = poseidon([chiave_segreta, 0]);')
    code.append('    field nullifier_calcolato = poseidon([chiave_segreta, id_evento]);')
    code.append('')
    code.append('    // 2. Percorso Merkle fino alla radice')
    code.append('    field lvl0 = if selettori[0] { poseidon([percorso_fratelli[0], mia_foglia]) } else { poseidon([mia_foglia, percorso_fratelli[0]]) };')
    for i in range(1, height):
        code.append(f'    field lvl{i} = if selettori[{i}] {{ poseidon([percorso_fratelli[{i}], lvl{i-1}]) }} else {{ poseidon([lvl{i-1}, percorso_fratelli[{i}]]) }};')
    code.append('')
    code.append('    // 3. Cifratura ElGamal della foglia sotto la chiave del consorzio')
    code.append('    BabyJubJubParams ctx = context();')
    code.append('    bool[256] r_bits = unpack256(casualita);')
    code.append('    field[2] c1 = scalarMult(r_bits, [ctx.Gu, ctx.Gv], ctx);')
    code.append('    field[2] chiave_condivisa = scalarMult(r_bits, pk, ctx);')
    code.append('    field c2 = mia_foglia + poseidon([chiave_condivisa[0], chiave_condivisa[1]]);')
    code.append('')
    code.append(f'    return (nullifier_calcolato, lvl{height-1}, c1, c2);')
    code.append('}')

    zok_path = os.path.join(target_dir, 'merkle_verifier.zok')
    with open(zok_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(code) + '\n')
    print(f"[+] Circuito generato: {zok_path}")


def run_command(cmd):
    print(f"[*] {' '.join(cmd)}")
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[ERRORE] {res.stdout}\n{res.stderr}")
        raise RuntimeError(f"Comando fallito con codice {res.returncode}")
    print(res.stdout.strip())
    return res


def compile_and_setup(height, project_path):
    """Compila il circuito ed esegue il setup Groth16 (proving.key + verification.key)."""
    rel = f"circuits/height_{height}"
    os.makedirs(os.path.join(project_path, rel), exist_ok=True)
    generate_zok_file(height, os.path.join(project_path, rel))
    docker = ["docker", "run", "--rm", "-v", f"{project_path}:/workspace", "-w", "/workspace", "zokrates/zokrates"]
    run_command(docker + ["zokrates", "compile", "-i", f"{rel}/merkle_verifier.zok", "-o", f"{rel}/out"])
    run_command(docker + ["zokrates", "setup", "-i", f"{rel}/out",
                          "-p", f"{rel}/proving.key", "-v", f"{rel}/verification.key"])
    print(f"[SUCCESS] Altezza {height}: compilazione e setup completati\n")


def main():
    project_path = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    heights = [int(h) for h in sys.argv[1:]] or HEIGHTS
    for h in heights:
        print(f"=== ALTEZZA {h} ===")
        compile_and_setup(h, project_path)
    print("NOTA: le nuove verification key vanno caricate su un ledger pulito (startup.bat).")


if __name__ == '__main__':
    main()
