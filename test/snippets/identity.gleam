import dream_access.{
  type Matcher, anyone, create_agent_ref, get_agent_id, through,
}
import dream_uuid.{type Uuid}

pub fn identity(stored_id: Uuid) -> #(Matcher, Uuid) {
  let support = create_agent_ref(stored_id)
  #(through(anyone(), support), get_agent_id(support))
}
