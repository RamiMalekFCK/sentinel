use std::collections::{HashMap, HashSet};

pub struct ProcInfo {
    pub image: String, // pelna sciezka
    pub cmdline: String,
    pub ppid: u32,
}

#[derive(Default)]
pub struct ProcessTree {
    procs: HashMap<u32, ProcInfo>,
}

pub fn basename(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase()
}

impl ProcessTree {
    pub fn start(&mut self, pid: u32, ppid: u32, image: String, cmdline: String) {
        self.procs.insert(pid, ProcInfo { image, cmdline, ppid });
    }

    pub fn exit(&mut self, pid: u32) -> Option<ProcInfo> {
        self.procs.remove(&pid)
    }

    pub fn get(&self, pid: u32) -> Option<&ProcInfo> {
        self.procs.get(&pid)
    }

    /// Nazwy przodkow (od najblizszego), zaczynajac od `pid`. Chroni przed petla (reuse PID).
    pub fn ancestors(&self, mut pid: u32) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        while out.len() < 16 && seen.insert(pid) {
            match self.procs.get(&pid) {
                Some(p) => {
                    out.push(basename(&p.image));
                    pid = p.ppid;
                }
                None => break,
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestors_walk_up() {
        let mut t = ProcessTree::default();
        t.start(1, 0, r"C:\Windows\explorer.exe".into(), String::new());
        t.start(2, 1, r"C:\Office\WINWORD.EXE".into(), String::new());
        assert_eq!(t.ancestors(2), vec!["winword.exe", "explorer.exe"]);
    }

    #[test]
    fn ancestors_survive_cycle() {
        let mut t = ProcessTree::default();
        t.start(1, 2, "a.exe".into(), String::new());
        t.start(2, 1, "b.exe".into(), String::new());
        assert_eq!(t.ancestors(1).len(), 2);
    }
}