use crate::app_ui::address::ui_display_pk;
use crate::crypto::ristretto::xelis_public_from_private;
use crate::crypto::secure::with_derived_key;
use crate::{utils::Bip32Path, AppSW};
use ledger_device_sdk::io::Comm;

pub fn handler_get_public_key(comm: &mut Comm, display: bool) -> Result<(), AppSW> {
    let data = comm.get_data().map_err(|_| AppSW::WrongApduLength)?;
    let path: Bip32Path = data.try_into()?;
    let pk_le = with_derived_key(path.as_ref(), |sk| {
        let pk_comp = xelis_public_from_private(sk.as_ref()).map_err(|_| AppSW::KeyDeriveFail)?;
        Ok(pk_comp.to_le_bytes())
    })?;
    if display {
        if !ui_display_pk(&pk_le)? {
            return Err(AppSW::Deny);
        }
    }
    comm.append(&[32u8]);
    comm.append(&pk_le);
    Ok(())
}
