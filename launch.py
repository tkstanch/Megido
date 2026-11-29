"""Megido - one launcher for Linux / macOS / Windows. Usage: python launch.py [--docker|--native]"""
import os, sys, subprocess, shutil
def run(cmd):
    print('> ' + ' '.join(cmd))
    return subprocess.run(cmd, check=True)
def main():
    use_docker = '--native' not in sys.argv
    if use_docker:
        if not shutil.which('docker'):
            print('Docker not found. Install Docker Desktop, or run: python launch.py --native')
            sys.exit(1)
        run(['docker', 'compose', 'up', '-d', '--build'])
        print('Megido running: http://localhost:8000')
    else:
        venv_py = os.path.join('.venv', 'Scripts', 'python.exe') if os.name == 'nt' else os.path.join('.venv', 'bin', 'python')
        if not os.path.exists(venv_py):
            run([sys.executable, '-m', 'venv', '.venv'])
            run([venv_py, '-m', 'pip', 'install', '-r', 'requirements.txt'])
        run([venv_py, 'manage.py', 'runserver', '0.0.0.0:8000'])
if __name__ == '__main__':
    main()
