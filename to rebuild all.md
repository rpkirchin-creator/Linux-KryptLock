check typescript Validation: npx tsc --noEmit
and
npm run build

To get this into the installed deb app, you'd rebuild and reinstall the deb

npm run build:deb
sudo apt install -y ./kryptlock_1.4.0_all.deb
run this inside terminal to overwrite
sudo apt install --reinstall -y ./kryptlock_1.4.0_all.deb

\# Rebuild first (so the .deb has the watermark fix baked in)
npm run build:deb

# Force install the locally built .deb over the existing one
sudo dpkg -i ./kryptlock_1.4.0_all.deb

# Fix any missing deps just in case
sudo apt-get install -f -y

# Launch
kryptlock-gui


sudo apt install --reinstall ./kryptlock_1.4.0_all.deb

# Rebuild the .deb (bakes krypt.png into it)
npm run build:deb

# Force reinstall over the existing copy (bypasses apt version check)
sudo dpkg -i --force-all ./kryptlock_1.4.0_all.deb

# Fix any missing deps, then launch
sudo apt-get install -f -y
kryptlock-gui

# 1. Force reinstall the rebuilt .deb (this installs MY version with the watermark)
sudo dpkg -i --force-all ./kryptlock_1.4.0_all.deb

# 2. Fix any missing deps
sudo apt-get install -f -y

# 3. Launch
kryptlock-gui
