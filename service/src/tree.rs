use std::collections::{HashMap, HashSet};

pub struct ProcInfo {
    pub image: String, 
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
    pub fn start(&mut self, pid: u32, ppid: u32, image: String) {
        self.procs.insert(pid, ProcInfo { image, ppid });
    }

    pub fn exit(&mut self, pid: u32) -> Option<ProcInfo> {
        self.procs.remove(&pid)
    }

    pub fn get(&self, pid: u32) -> Option<&ProcInfo> {
        self.procs.get(&pid)
    }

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
        t.start(1, 0, r"C:\Windows\explorer.exe".into());
        t.start(2, 1, r"C:\Office\WINWORD.EXE".into());
        assert_eq!(t.ancestors(2), vec!["winword.exe", "explorer.exe"]);
    }

    #[test]
    fn ancestors_survive_cycle() {
        let mut t = ProcessTree::default();
        t.start(1, 2, "a.exe".into());
        t.start(2, 1, "b.exe".into());
        assert_eq!(t.ancestors(1).len(), 2);
    }
}