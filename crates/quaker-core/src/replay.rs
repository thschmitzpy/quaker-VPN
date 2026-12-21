//! Janela deslizante anti-replay (algoritmo da RFC 6479, o mesmo do WireGuard).
//!
//! Um atacante na rede pode capturar um datagrama válido e reenviá-lo. A tag
//! Poly1305 continua correta, então só a cifra não basta: o receptor precisa
//! lembrar quais contadores já viu.
//!
//! Guardar todos seria inviável, então só os últimos `WINDOW_SIZE` contadores
//! são lembrados num bitmap. Pacotes mais antigos que a janela são recusados,
//! o que ainda tolera a reordenação normal do UDP.
//!
//! ```text
//!             ◄──────────── WINDOW_SIZE ────────────►
//!   recusado  │ bit=1 já visto · bit=0 aceitável    │ last │ futuro: aceito e desliza a janela
//! ```

const BLOCK_BITS: u64 = u64::BITS as u64;
const BLOCKS: usize = 32;
const RING_BLOCKS: u64 = BLOCKS as u64;

/// Quantos contadores para trás do maior já recebido ainda são aceitos.
/// Um bloco do anel fica reservado para o avanço da janela.
pub const WINDOW_SIZE: u64 = (RING_BLOCKS - 1) * BLOCK_BITS;

#[derive(Debug, Clone)]
pub struct ReplayWindow {
    bitmap: [u64; BLOCKS],
    last: u64,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            bitmap: [0; BLOCKS],
            last: 0,
        }
    }

    /// Devolve `true` se o contador é inédito e o registra como visto.
    ///
    /// Só deve ser chamada **depois** de o pacote passar pela verificação da
    /// tag. Caso contrário, um atacante faria a janela avançar com contadores
    /// forjados e o tráfego legítimo passaria a ser recusado.
    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if counter.saturating_add(WINDOW_SIZE) < self.last {
            return false;
        }

        let index = counter / BLOCK_BITS;
        if counter > self.last {
            let current = self.last / BLOCK_BITS;
            let advance = (index - current).min(RING_BLOCKS);
            for i in 1..=advance {
                self.bitmap[((current + i) % RING_BLOCKS) as usize] = 0;
            }
            self.last = counter;
        }

        let block = (index % RING_BLOCKS) as usize;
        let bit = 1u64 << (counter % BLOCK_BITS);
        if self.bitmap[block] & bit != 0 {
            return false;
        }
        self.bitmap[block] |= bit;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aceita_sequencia_e_recusa_repeticao() {
        let mut window = ReplayWindow::new();

        for counter in 0..500 {
            assert!(window.check_and_update(counter));
        }
        assert!(!window.check_and_update(499));
        assert!(!window.check_and_update(0));
    }

    #[test]
    fn aceita_fora_de_ordem_dentro_da_janela() {
        let mut window = ReplayWindow::new();

        assert!(window.check_and_update(10));
        assert!(window.check_and_update(8));
        assert!(window.check_and_update(9));
        assert!(!window.check_and_update(8));
    }

    #[test]
    fn limite_exato_da_janela() {
        let mut window = ReplayWindow::new();
        let last = 10_000;
        assert!(window.check_and_update(last));

        assert!(window.check_and_update(last - WINDOW_SIZE));
        assert!(!window.check_and_update(last - WINDOW_SIZE - 1));
    }

    #[test]
    fn salto_grande_limpa_a_janela_antiga() {
        let mut window = ReplayWindow::new();
        assert!(window.check_and_update(5));

        let start = 1_800_000_000_000_000_000;
        assert!(window.check_and_update(start));
        assert!(window.check_and_update(start + 1));
        assert!(!window.check_and_update(start));
        assert!(!window.check_and_update(5));
    }

    #[test]
    fn bits_reaproveitados_do_anel_nao_herdam_estado() {
        let mut window = ReplayWindow::new();
        // Percorre o anel várias vezes: cada bloco é limpo antes de ser reusado.
        for counter in (0..20_000).step_by(3) {
            assert!(window.check_and_update(counter));
        }
        assert!(window.check_and_update(19_999));
        assert!(window.check_and_update(19_997));
    }
}
